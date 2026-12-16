import unittest
from collections.abc import Generator
from datetime import timedelta
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app import main as auth
from app import sms
from app.access import utcnow
from app.database import get_db
from app.models import (
    AccessRoleAssignment,
    Base,
    ExternalOrganizationMembership,
    OperatorEmploymentPeriod,
    OperatorPosition,
    OperatorPositionAssignment,
    OtpSmsDelivery,
    RefreshToken,
    RegistrationChallenge,
    RegistrationTicket,
    ServiceClient,
    User,
    UserConsent,
    UserLoginMethod,
)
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


class AuthApiTestCase(unittest.TestCase):
    """SQLite-backed FastAPI client with isolated auth state per test."""

    @classmethod
    def setUpClass(cls):
        cls.active_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        settings.jwt_private_key = private_pem(cls.active_key)
        settings.jwt_private_key_path = None
        settings.jwt_previous_public_keys = None
        settings.jwt_key_id = "oms1-test-key"
        settings.jwt_issuer = "urn:it-spectr:oms1"
        settings.jwt_user_audience = "oms-api"
        settings.access_token_expire_minutes = 60
        settings.refresh_token_ttl_days = 30
        cls.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(cls.engine)
        cls.Session = sessionmaker(bind=cls.engine, expire_on_commit=False)
        auth.publish_event = lambda *args, **kwargs: None

        def override_get_db() -> Generator[Session, None, None]:
            db = cls.Session()
            try:
                yield db
            finally:
                db.close()

        auth.app.dependency_overrides[get_db] = override_get_db
        cls.client = TestClient(auth.app, raise_server_exceptions=False)

    @classmethod
    def tearDownClass(cls):
        auth.app.dependency_overrides.clear()

    def setUp(self):
        settings.sms_provider = "mock"
        settings.otp_sms_global_daily_limit = None
        settings.otp_challenge_ttl_seconds = 300
        settings.otp_reset_ttl_seconds = 900
        settings.otp_resend_cooldown_seconds = 60
        settings.otp_max_attempts = 3
        settings.registration_ticket_ttl_seconds = 900
        settings.refresh_token_ttl_days = 30
        sms._mock_sender.messages.clear()
        with self.Session() as db:
            for model in (
                RefreshToken,
                UserConsent,
                RegistrationTicket,
                RegistrationChallenge,
                OtpSmsDelivery,
                AccessRoleAssignment,
                OperatorPositionAssignment,
                ExternalOrganizationMembership,
                OperatorEmploymentPeriod,
                UserLoginMethod,
                User,
                ServiceClient,
                OperatorPosition,
            ):
                db.query(model).delete()
            db.commit()

    def tearDown(self):
        settings.otp_sms_global_daily_limit = None
        settings.sms_provider = "mock"
        sms._mock_sender.messages.clear()

    def add_user(
        self,
        username: str,
        password: str = "secret-pass",
        person_id: int | None = None,
        roles: tuple[str, ...] = (),
        consents: tuple[tuple[str, str], ...] = (),
        phone: str | None = None,
    ) -> User:
        with self.Session() as db:
            user = User(
                id=str(uuid4()),
                username=username,
                password_hash=auth.password_context.hash(password),
                person_id=person_id,
                display_name="Test User",
                scopes=["operations"],
            )
            db.add(user)
            db.flush()
            now = utcnow()
            for role in roles:
                db.add(
                    AccessRoleAssignment(
                        id=str(uuid4()),
                        user_id=user.id,
                        role_code=role,
                        valid_from=now - timedelta(days=1),
                        status="active",
                        granted_at=now,
                    )
                )
            for code, version in consents:
                db.add(
                    UserConsent(
                        id=str(uuid4()),
                        user_id=user.id,
                        consent_code=code,
                        version=version,
                        accepted_at=now,
                        accepted_by_user_id=user.id,
                    )
                )
            if phone is not None:
                db.add(
                    UserLoginMethod(
                        id=str(uuid4()),
                        user_id=user.id,
                        method_type="phone",
                        identifier=phone,
                        verified_at=now,
                        valid_from=now,
                    )
                )
            db.commit()
            return db.query(User).filter(User.id == user.id).one()

    def add_performer(self, phone: str, password: str = "secret-pass", person_id: int = 1042) -> User:
        return self.add_user(
            phone,
            password=password,
            person_id=person_id,
            roles=("performer",),
            consents=(
                ("personal_data_processing", "2026-05-01"),
                ("self_employed_terms", "2026-05-01"),
                ("offer_notifications", "2026-05-01"),
            ),
            phone=phone,
        )

    def add_admin(self, username: str = "admin", password: str = "admin-pass") -> User:
        return self.add_user(username, password=password, roles=("administrator",))

    def access_token(self, user: User) -> str:
        with self.Session() as db:
            fresh = db.query(User).filter(User.id == user.id).one()
            response = auth.create_user_token(db, fresh, issue_refresh=False)
            db.commit()
            return response.access_token

    def auth_headers(self, user: User) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.access_token(user)}"}

    def start_registration(self, phone: str = "+79991234567"):
        return self.client.post(
            "/auth/registration/phone-verifications",
            json={"phone": phone, "locale": "ru-RU"},
        )

    def confirm_registration(self, challenge_id: str, code: str = "000000"):
        return self.client.post(
            f"/auth/registration/phone-verifications/{challenge_id}/confirm",
            json={"code": code},
        )

    def registration_payload(self, ticket: str, password: str = "S3cure-pass") -> dict:
        return {
            "registration_ticket": ticket,
            "password": password,
            "last_name": "Петров",
            "first_name": "Иван",
            "middle_name": None,
            "gender": "M",
            "email": "ivan@example.com",
            "consents": [
                {"code": "personal_data_processing", "version": "2026-05-01", "accepted": True},
                {"code": "self_employed_terms", "version": "2026-05-01", "accepted": True},
                {"code": "offer_notifications", "version": "2026-05-01", "accepted": True},
            ],
        }

    def complete_registration(self, ticket: str, password: str = "S3cure-pass"):
        return self.client.post(
            "/auth/registration",
            json=self.registration_payload(ticket, password),
            headers={"Idempotency-Key": str(uuid4())},
        )

    def issue_ticket(self, phone: str = "+79991234567") -> str:
        start = self.start_registration(phone)
        self.assertEqual(start.status_code, 202, start.text)
        confirm = self.confirm_registration(start.json()["challenge_id"])
        self.assertEqual(confirm.status_code, 200, confirm.text)
        return confirm.json()["registration_ticket"]

    def claimed_consents(self, token: str) -> list[str]:
        from jose import jwt

        claims = jwt.decode(
            token,
            public_pem(self.active_key),
            algorithms=["RS256"],
            audience="oms-api",
            issuer="urn:it-spectr:oms1",
        )
        return claims.get("consents", [])
