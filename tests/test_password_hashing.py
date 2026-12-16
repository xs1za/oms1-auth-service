import unittest
from datetime import timedelta
from uuid import uuid4

from passlib.context import CryptContext

from app.access import utcnow
from app.models import AccessRoleAssignment, User
from support import AuthApiTestCase

LEGACY_BCRYPT = CryptContext(schemes=["bcrypt"])


class PasswordHashingTestCase(AuthApiTestCase):
    def login(self, username: str, password: str):
        return self.client.post("/auth/token", json={"username": username, "password": password})

    def setUp(self):
        super().setUp()
        from app import auth_flows
        from app.people_client import PersonRegistrationResult

        self.person_calls = []
        self.original_register_person = auth_flows.register_person

        def fake_register_person(ticket_id, **kwargs):
            self.person_calls.append(ticket_id)
            return PersonRegistrationResult(
                person_id=1234,
                performer={"status": "pending_verification"},
            )

        auth_flows.register_person = fake_register_person

    def tearDown(self):
        from app import auth_flows

        auth_flows.register_person = self.original_register_person
        super().tearDown()

    def add_legacy_user(self, username: str, password: str) -> User:
        with self.Session() as db:
            user = User(
                id=str(uuid4()),
                username=username,
                password_hash=LEGACY_BCRYPT.hash(password),
                display_name="Legacy User",
                scopes=[],
            )
            db.add(user)
            db.flush()
            now = utcnow()
            db.add(
                AccessRoleAssignment(
                    id=str(uuid4()),
                    user_id=user.id,
                    role_code="performer",
                    valid_from=now - timedelta(days=1),
                    status="active",
                    granted_at=now,
                )
            )
            db.commit()
            return db.query(User).filter(User.id == user.id).one()

    def test_passwords_longer_than_72_bytes_do_not_collide(self):
        from app.security import password_context

        prefix = "a" * 80
        first_password = prefix + "x"
        second_password = prefix + "y"

        stored_hash = password_context.hash(first_password)
        self.assertTrue(password_context.verify(first_password, stored_hash))
        self.assertFalse(password_context.verify(second_password, stored_hash))

    def test_registration_accepts_128_unicode_chars_and_login_is_exact(self):
        password = "я" * 128
        ticket = self.issue_ticket()
        complete = self.complete_registration(ticket, password)
        self.assertEqual(complete.status_code, 201, complete.text)

        exact = self.login("+79991234567", password)
        self.assertEqual(exact.status_code, 200, exact.text)
        wrong = self.login("+79991234567", "я" * 127 + "ю")
        self.assertEqual(wrong.status_code, 401, wrong.text)

        too_long = self.complete_registration(self.issue_ticket("+79990000001"), password + "!")
        self.assertEqual(too_long.status_code, 422, too_long.text)
        self.assertEqual(too_long.json()["detail"]["code"], "weak_password")
        self.assertEqual(len(self.person_calls), 1)

    def test_legacy_bcrypt_password_hash_still_verifies(self):
        self.add_legacy_user("+79991234567", "legacy-pass")

        response = self.login("+79991234567", "legacy-pass")

        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json()["refresh_token"])


if __name__ == "__main__":
    unittest.main()
