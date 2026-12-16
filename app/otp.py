"""Phone normalisation, OTP hashing and phone encryption helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.settings import settings

DEFAULT_OTP_SMS_HMAC_KEY = "oms1-dev-otp-sms-hmac-key"
DEFAULT_OTP_CODE_HMAC_KEY = "oms1-dev-otp-code-hmac-key"
DEFAULT_OTP_PHONE_ENCRYPTION_KEY = "oms1-dev-otp-phone-encryption-key"
PHONE_ENCRYPTION_PREFIX = "v1:"


PHONE_CHARS = re.compile(r"^\+?[\d\s\-()]+$")


def normalize_phone(raw: str) -> str | None:
    """Normalize a Russian phone number to E.164 (+7XXXXXXXXXX).

    The service sends OTP SMS only to Russian numbers, so international
    numbers are rejected instead of consuming the SMS budget.
    """

    candidate = (raw or "").strip()
    if not candidate or not PHONE_CHARS.match(candidate):
        return None
    digits = re.sub(r"\D", "", candidate)
    if candidate.startswith("+"):
        if len(digits) != 11 or not digits.startswith("7"):
            return None
    elif len(digits) == 11 and digits[0] in "78":
        digits = "7" + digits[1:]
    elif len(digits) == 10:
        digits = "7" + digits
    else:
        return None
    return "+" + digits if digits.startswith("7") else None


def _secret(value: str | None, default: str) -> bytes:
    return ((value or "").strip() or default).encode("utf-8")


def phone_hmac_key() -> bytes:
    return _secret(settings.otp_sms_hmac_key, DEFAULT_OTP_SMS_HMAC_KEY)


def code_hmac_key() -> bytes:
    return _secret(settings.otp_code_hmac_key, DEFAULT_OTP_CODE_HMAC_KEY)


def phone_hash(phone: str) -> str:
    return hmac.new(phone_hmac_key(), phone.encode("utf-8"), hashlib.sha256).hexdigest()


def phone_hash_prefix(phone_hash_value: str) -> str:
    return phone_hash_value[:12]


def code_hash(challenge_id: str, code: str) -> str:
    payload = f"{challenge_id}{code}".encode("utf-8")
    return hmac.new(code_hmac_key(), payload, hashlib.sha256).hexdigest()


def hash_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_opaque_token() -> str:
    return secrets.token_urlsafe(48)


def registration_ticket_value(ticket_id: str) -> str:
    payload = f"registration-ticket:{ticket_id}".encode("utf-8")
    digest = hmac.new(code_hmac_key(), payload, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def generate_otp_code() -> str:
    if (settings.sms_provider or "").strip().lower() == "mock":
        return "000000"
    return f"{secrets.randbelow(1_000_000):06d}"


def _encryption_key() -> bytes:
    secret = _secret(settings.otp_phone_encryption_key, DEFAULT_OTP_PHONE_ENCRYPTION_KEY)
    return hashlib.sha256(secret).digest()


def encrypt_phone(phone: str) -> str:
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(_encryption_key()).encrypt(nonce, phone.encode("utf-8"), None)
    encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
    return PHONE_ENCRYPTION_PREFIX + encoded


def decrypt_phone(value: str) -> str:
    if not value.startswith(PHONE_ENCRYPTION_PREFIX):
        raise ValueError("unsupported phone ciphertext format")
    encoded = value[len(PHONE_ENCRYPTION_PREFIX) :]
    raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    nonce, ciphertext = raw[:12], raw[12:]
    plaintext = AESGCM(_encryption_key()).decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")
