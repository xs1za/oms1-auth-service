import json
import unittest
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jose import JWTError, jwt
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main as auth
from app import token_keys
from app.access import utcnow
from app.models import AccessRoleAssignment, Base, User
from app.settings import settings


def private_pem(key: rsa.RSAPrivateKey) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def public_pem(key: rsa.RSAPrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


class AccessTokenTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.active_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.previous_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.engine = create_engine(
            "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
        )
        Base.metadata.create_all(cls.engine)
        cls.Session = sessionmaker(bind=cls.engine, expire_on_commit=False)

    def setUp(self):
        settings.jwt_private_key = private_pem(self.active_key)
        settings.jwt_private_key_path = None
        settings.jwt_previous_public_keys = None
        settings.jwt_key_id = "oms1-active"
        settings.jwt_issuer = "urn:it-spectr:oms1"
        settings.jwt_user_audience = "oms-api"
        settings.access_token_expire_minutes = 60
        with self.Session() as db:
            db.query(AccessRoleAssignment).delete()
            db.query(User).delete()
            db.commit()

    def tearDown(self):
        settings.access_token_expire_minutes = 60

    def make_user_token(self, auth_version: int = 3):
        with self.Session() as db:
            user = User(
                id=str(uuid4()),
                username="operator.1042",
                password_hash="not-used",
                person_id=1042,
                scopes=["operations"],
                auth_version=auth_version,
            )
            db.add(user)
            db.add(
                AccessRoleAssignment(
                    id=str(uuid4()),
                    user_id=user.id,
                    role_code="manager",
                    valid_from=utcnow() - timedelta(days=1),
                    status="active",
                    auth_version=1,
                )
            )
            db.commit()
            return auth.create_user_token(db, user)

    def test_service_token_is_rs256_with_kid_issuer_audience_and_timestamps(self):
        response = auth.create_token("OMS2", "service", ["auth.verify", "employees"])

        header = jwt.get_unverified_header(response.access_token)
        claims = jwt.decode(
            response.access_token,
            public_pem(self.active_key),
            algorithms=["RS256"],
            audience="OMS2",
            issuer="urn:it-spectr:oms1",
        )

        self.assertEqual(header["alg"], "RS256")
        self.assertEqual(header["kid"], "oms1-active")
        self.assertEqual(claims["iss"], "urn:it-spectr:oms1")
        self.assertEqual(claims["aud"], "OMS2")
        self.assertEqual(claims["typ"], "service")
        self.assertEqual(claims["sub"], "OMS2")
        self.assertEqual(claims["scopes"], ["auth.verify", "employees"])
        self.assertIsInstance(claims["iat"], int)
        self.assertIsInstance(claims["exp"], int)
        self.assertEqual(claims["exp"] - claims["iat"], 3600)
        self.assertTrue(claims["jti"])
        self.assertNotIn("roles", claims)
        self.assertIsNone(response.refresh_token)
        self.assertIsNone(response.refresh_expires_at)

    def test_user_token_contains_uid_roles_scopes_auth_version_and_audience(self):
        response = self.make_user_token(auth_version=3)

        header = jwt.get_unverified_header(response.access_token)
        claims = jwt.decode(
            response.access_token,
            public_pem(self.active_key),
            algorithms=["RS256"],
            audience="oms-api",
            issuer="urn:it-spectr:oms1",
        )

        self.assertEqual(header["alg"], "RS256")
        self.assertEqual(header["kid"], "oms1-active")
        self.assertEqual(claims["iss"], "urn:it-spectr:oms1")
        self.assertEqual(claims["aud"], "oms-api")
        self.assertEqual(claims["typ"], "user")
        self.assertEqual(claims["sub"], "operator.1042")
        with self.Session() as db:
            expected_uid = db.query(User).one().id
        self.assertEqual(claims["uid"], expected_uid)
        self.assertEqual(claims["roles"], ["manager"])
        self.assertEqual(claims["scopes"], ["operations"])
        self.assertEqual(claims["consents"], [])
        self.assertEqual(claims["auth_version"], 3)
        self.assertEqual(claims["person_id"], "1042")
        self.assertIsInstance(claims["iat"], int)
        self.assertIsInstance(claims["exp"], int)
        self.assertTrue(claims["jti"])
        self.assertTrue(response.refresh_token)
        self.assertIsNotNone(response.refresh_expires_at)

    def test_single_ttl_setting_applies_to_user_and_service_tokens(self):
        settings.access_token_expire_minutes = 5

        service = auth.create_token("OMS3", "service", ["reports"])
        user = self.make_user_token()
        service_claims = jwt.decode(
            service.access_token,
            public_pem(self.active_key),
            algorithms=["RS256"],
            audience="OMS3",
            issuer="urn:it-spectr:oms1",
        )
        user_claims = jwt.decode(
            user.access_token,
            public_pem(self.active_key),
            algorithms=["RS256"],
            audience="oms-api",
            issuer="urn:it-spectr:oms1",
        )

        self.assertEqual(service_claims["exp"] - service_claims["iat"], 300)
        self.assertEqual(user_claims["exp"] - user_claims["iat"], 300)
        self.assertLessEqual(
            user.expires_at - datetime_from_claim(user_claims["iat"]),
            timedelta(minutes=5, seconds=1),
        )

    def test_jwks_returns_only_public_rsa_keys(self):
        payload = auth.jwks()

        self.assertEqual(len(payload["keys"]), 1)
        jwk = payload["keys"][0]
        self.assertEqual(
            set(jwk),
            {"kty", "use", "alg", "kid", "n", "e"},
        )
        self.assertEqual(jwk["kty"], "RSA")
        self.assertEqual(jwk["use"], "sig")
        self.assertEqual(jwk["alg"], "RS256")
        self.assertEqual(jwk["kid"], "oms1-active")
        serialized = json.dumps(payload)
        self.assertNotIn("PRIVATE", serialized)
        self.assertNotIn("BEGIN", serialized)

    def test_jwks_contains_active_and_previous_keys_after_rotation(self):
        settings.jwt_previous_public_keys = json.dumps(
            [{"kid": "oms1-previous", "public_key_pem": public_pem(self.previous_key)}]
        )
        payload = auth.jwks()
        self.assertEqual({key["kid"] for key in payload["keys"]}, {"oms1-active", "oms1-previous"})
        for key in payload["keys"]:
            self.assertEqual(set(key), {"kty", "use", "alg", "kid", "n", "e"})
        serialized = json.dumps(payload)
        self.assertNotIn("PRIVATE", serialized)
        self.assertNotIn("d", payload["keys"][0])

        previous_claims = {
            "iss": "urn:it-spectr:oms1",
            "aud": "OMS2",
            "typ": "service",
            "sub": "OMS2",
            "scopes": ["auth.verify"],
            "iat": int(utcnow().timestamp()),
            "exp": int((utcnow() + timedelta(minutes=5)).timestamp()),
            "jti": str(uuid4()),
        }
        previous_token = jwt.encode(
            previous_claims,
            private_pem(self.previous_key),
            algorithm="RS256",
            headers={"kid": "oms1-previous"},
        )
        decoded = token_keys.decode_access_token(previous_token)
        self.assertEqual(decoded["sub"], "OMS2")

    def test_unknown_kid_invalid_signature_and_hs256_are_rejected(self):
        claims = {
            "iss": "urn:it-spectr:oms1",
            "aud": "OMS2",
            "typ": "service",
            "sub": "OMS2",
            "scopes": ["auth.verify"],
            "iat": int(utcnow().timestamp()),
            "exp": int((utcnow() + timedelta(minutes=5)).timestamp()),
            "jti": str(uuid4()),
        }

        unknown_kid = jwt.encode(
            claims,
            private_pem(self.active_key),
            algorithm="RS256",
            headers={"kid": "oms1-missing"},
        )
        with self.assertRaises(JWTError):
            token_keys.decode_access_token(unknown_kid)

        wrong_signature = jwt.encode(
            claims,
            private_pem(self.other_key),
            algorithm="RS256",
            headers={"kid": "oms1-active"},
        )
        with self.assertRaises(JWTError):
            token_keys.decode_access_token(wrong_signature)

        hs256 = jwt.encode(claims, "shared-secret", algorithm="HS256", headers={"kid": "oms1-active"})
        with self.assertRaises(JWTError):
            token_keys.decode_access_token(hs256)

    def test_missing_private_key_is_rejected(self):
        settings.jwt_private_key = None
        settings.jwt_private_key_path = None

        with self.assertRaises(token_keys.TokenKeyError):
            auth.create_token("OMS2", "service", ["auth.verify"])
        with self.assertRaises(token_keys.TokenKeyError):
            auth.jwks()

    def test_claim_format_is_validated_before_signing(self):
        base_claims = {
            "iss": "urn:it-spectr:oms1",
            "aud": "OMS2",
            "typ": "service",
            "sub": "OMS2",
            "scopes": ["auth.verify"],
            "iat": int(utcnow().timestamp()),
            "exp": int((utcnow() + timedelta(minutes=5)).timestamp()),
            "jti": str(uuid4()),
        }

        without_jti = dict(base_claims)
        without_jti.pop("jti")
        with self.assertRaises(token_keys.TokenKeyError):
            token_keys.encode_access_token(without_jti)

        wrong_issuer = dict(base_claims, iss="urn:example:issuer")
        with self.assertRaises(token_keys.TokenKeyError):
            token_keys.encode_access_token(wrong_issuer)

        expired = dict(base_claims, exp=base_claims["iat"])
        with self.assertRaises(token_keys.TokenKeyError):
            token_keys.encode_access_token(expired)

    def test_jwks_route_is_registered_without_security(self):
        routes = {route.path: route for route in auth.app.routes}
        self.assertIn("/.well-known/jwks.json", routes)
        self.assertEqual(routes["/.well-known/jwks.json"].dependant.dependencies, [])


def datetime_from_claim(value: int) -> datetime:
    return datetime.fromtimestamp(value, tz=timezone.utc)


if __name__ == "__main__":
    unittest.main()
