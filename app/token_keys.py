"""RSA signing keys and access-token helpers for OMS1.

Private material is read from the runtime secret or a local ignored file.  The
module never exposes private key parameters: JWKS output contains public RSA
members only.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jose import JWTError, jwt

from app.settings import settings

TOKEN_ALGORITHM = "RS256"


class TokenKeyError(RuntimeError):
    """Raised when the signing key is missing or is not an RSA private key."""


@dataclass(frozen=True)
class SigningKey:
    kid: str
    private_key_pem: str
    public_key_pem: str
    public_jwk: dict


@dataclass(frozen=True)
class VerificationKey:
    kid: str
    public_key_pem: str
    public_jwk: dict


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _base64url_int(value: int) -> str:
    length = max(1, (value.bit_length() + 7) // 8)
    return _base64url(value.to_bytes(length, "big"))


def _normalize_pem(value: str) -> str:
    pem = value.strip()
    if "\n" not in pem and "\\n" in pem:
        pem = pem.replace("\\n", "\n")
    return pem


def _load_pem_private_key(pem: str) -> rsa.RSAPrivateKey:
    try:
        key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    except (TypeError, ValueError) as exc:
        raise TokenKeyError("JWT private key is not a valid PEM RSA key") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TokenKeyError("JWT private key must be an RSA private key")
    return key


def _load_pem_public_key(pem: str) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_pem_public_key(pem.encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise TokenKeyError("JWT previous key is not a valid PEM public key") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise TokenKeyError("JWT previous key must be an RSA public key")
    return key


def _public_key_pem(key: rsa.RSAPublicKey) -> str:
    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def _public_jwk(key: rsa.RSAPublicKey, kid: str) -> dict:
    numbers = key.public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": TOKEN_ALGORITHM,
        "kid": kid,
        "n": _base64url_int(numbers.n),
        "e": _base64url_int(numbers.e),
    }


def key_id_for(key: rsa.RSAPublicKey) -> str:
    """Return RFC 7638 JWK thumbprint used as a stable ``kid``."""

    numbers = key.public_numbers()
    canonical = json.dumps(
        {
            "e": _base64url_int(numbers.e),
            "kty": "RSA",
            "n": _base64url_int(numbers.n),
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    return _base64url(hashlib.sha256(canonical.encode("ascii")).digest())


def _configured_private_key_pem() -> str:
    pem = (settings.jwt_private_key or "").strip()
    if not pem and settings.jwt_private_key_path:
        try:
            pem = Path(settings.jwt_private_key_path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise TokenKeyError("JWT private key file could not be read") from exc
    if not pem:
        raise TokenKeyError("JWT_PRIVATE_KEY or JWT_PRIVATE_KEY_PATH is not configured")
    return _normalize_pem(pem)


def active_signing_key() -> SigningKey:
    pem = _configured_private_key_pem()
    private_key = _load_pem_private_key(pem)
    public_key = private_key.public_key()
    kid = (settings.jwt_key_id or "").strip() or key_id_for(public_key)
    return SigningKey(
        kid=kid,
        private_key_pem=pem,
        public_key_pem=_public_key_pem(public_key),
        public_jwk=_public_jwk(public_key, kid),
    )


def previous_verification_keys() -> list[VerificationKey]:
    raw = (settings.jwt_previous_public_keys or "").strip()
    if not raw:
        return []
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise TokenKeyError("JWT_PREVIOUS_PUBLIC_KEYS must be a JSON array") from exc
    if isinstance(entries, dict):
        entries = [{"kid": kid, "public_key_pem": pem} for kid, pem in entries.items()]
    if not isinstance(entries, list):
        raise TokenKeyError("JWT_PREVIOUS_PUBLIC_KEYS must be a JSON array")

    keys: list[VerificationKey] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise TokenKeyError("JWT_PREVIOUS_PUBLIC_KEYS entries must be objects")
        pem = entry.get("public_key_pem") or entry.get("pem")
        if not isinstance(pem, str) or not pem.strip():
            raise TokenKeyError("JWT_PREVIOUS_PUBLIC_KEYS entry is missing public_key_pem")
        public_key = _load_pem_public_key(_normalize_pem(pem))
        kid = str(entry.get("kid") or "").strip() or key_id_for(public_key)
        keys.append(
            VerificationKey(
                kid=kid,
                public_key_pem=_public_key_pem(public_key),
                public_jwk=_public_jwk(public_key, kid),
            )
        )
    return keys


def verification_keys() -> list[VerificationKey]:
    active = active_signing_key()
    keys = [
        VerificationKey(
            kid=active.kid,
            public_key_pem=active.public_key_pem,
            public_jwk=active.public_jwk,
        )
    ]
    seen = {active.kid}
    for key in previous_verification_keys():
        if key.kid in seen:
            continue
        seen.add(key.kid)
        keys.append(key)
    return keys


def jwks() -> dict:
    return {"keys": [key.public_jwk for key in verification_keys()]}


def _validate_claims(claims: dict) -> None:
    for name in ("iss", "aud", "typ", "sub", "iat", "exp", "jti"):
        value = claims.get(name)
        if value is None or (isinstance(value, str) and not value.strip()):
            raise TokenKeyError(f"access token claim {name} is missing")
    if claims["iss"] != settings.jwt_issuer:
        raise TokenKeyError("access token issuer does not match JWT_ISSUER")
    if claims["typ"] not in {"user", "service"}:
        raise TokenKeyError("access token typ must be user or service")
    if not isinstance(claims["sub"], str) or not isinstance(claims["aud"], str):
        raise TokenKeyError("access token sub and aud must be strings")
    issued_at = claims["iat"]
    expires_at = claims["exp"]
    if not isinstance(issued_at, int) or not isinstance(expires_at, int):
        raise TokenKeyError("access token iat and exp must be integer timestamps")
    if expires_at <= issued_at:
        raise TokenKeyError("access token exp must be later than iat")


def encode_access_token(claims: dict) -> str:
    _validate_claims(claims)
    key = active_signing_key()
    if not key.kid.strip():
        raise TokenKeyError("access token kid is missing")
    return jwt.encode(
        claims,
        key.private_key_pem,
        algorithm=TOKEN_ALGORITHM,
        headers={"kid": key.kid, "typ": "JWT"},
    )


def decode_access_token(token: str) -> dict:
    try:
        header = jwt.get_unverified_header(token)
    except JWTError as exc:
        raise JWTError("Invalid token header") from exc
    if header.get("alg") != TOKEN_ALGORITHM:
        raise JWTError("Unsupported token algorithm")
    kid = str(header.get("kid") or "").strip()
    if not kid:
        raise JWTError("Token key id is missing")

    candidates = [key for key in verification_keys() if key.kid == kid]
    if not candidates:
        raise JWTError("Unknown token key id")

    last_error: JWTError | None = None
    for key in candidates:
        try:
            return jwt.decode(
                token,
                key.public_key_pem,
                algorithms=[TOKEN_ALGORITHM],
                issuer=settings.jwt_issuer,
                options={"verify_aud": False},
            )
        except JWTError as exc:
            last_error = exc
    raise JWTError("Invalid token signature") from last_error
