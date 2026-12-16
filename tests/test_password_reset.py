import unittest
from datetime import datetime, timedelta
from uuid import uuid4

from app import auth_flows, sms
from app.access import utcnow
from app.models import OtpSmsDelivery, RegistrationChallenge, User
from app.otp import phone_hash
from app.sms import SmsProviderUnavailable
from support import AuthApiTestCase


class PasswordResetTestCase(AuthApiTestCase):
    def request_reset(self, phone: str = "+79991234567"):
        return self.client.post(
            "/auth/password-reset/requests",
            json={"phone": phone},
        )

    def confirm_reset(self, request_id: str, code: str = "000000", password: str = "New-secure-pass"):
        return self.client.post(
            "/auth/password-reset/confirm",
            json={"request_id": request_id, "code": code, "new_password": password},
        )

    def test_password_reset_changes_password_and_revokes_sessions(self):
        performer = self.add_performer("+79991234567")
        login = self.client.post(
            "/auth/token",
            json={"username": "+79991234567", "password": "secret-pass"},
        ).json()
        old_access = {"Authorization": f"Bearer {login['access_token']}"}

        request = self.request_reset()

        self.assertEqual(request.status_code, 202, request.text)
        body = request.json()
        self.assertTrue(body["request_id"])
        self.assertEqual(body["delivery_channel"], "sms")
        self.assertIn("000000", sms._mock_sender.messages[-1]["text"])
        expires_at = datetime.fromisoformat(body["expires_at"])
        self.assertGreater(expires_at, datetime.fromisoformat(utcnow().isoformat()))
        self.assertLessEqual(expires_at - datetime.fromisoformat(utcnow().isoformat()), timedelta(seconds=901))

        confirm = self.confirm_reset(body["request_id"])

        self.assertEqual(confirm.status_code, 204, confirm.text)
        with self.Session() as db:
            stored = db.query(User).filter_by(id=performer.id).one()
            self.assertTrue(auth_flows.password_context.verify("New-secure-pass", stored.password_hash))
            self.assertEqual(stored.auth_version, 2)
            challenge = db.query(RegistrationChallenge).one()
            self.assertEqual(challenge.status, "consumed")
            self.assertIsNotNone(challenge.consumed_at)

        old_login = self.client.post(
            "/auth/token",
            json={"username": "+79991234567", "password": "secret-pass"},
        )
        self.assertEqual(old_login.status_code, 401, old_login.text)
        new_login = self.client.post(
            "/auth/token",
            json={"username": "+79991234567", "password": "New-secure-pass"},
        )
        self.assertEqual(new_login.status_code, 200, new_login.text)

        reused = self.client.post(
            "/auth/refresh",
            json={"refresh_token": login["refresh_token"]},
        )
        self.assertEqual(reused.status_code, 401, reused.text)
        self.assertEqual(reused.json()["detail"]["code"], "refresh_token_reused")
        me = self.client.get("/auth/me", headers=old_access)
        self.assertEqual(me.status_code, 401, me.text)
        self.assertEqual(me.json()["detail"]["code"], "token_revoked")

    def test_unknown_phone_returns_same_contract_without_code(self):
        request = self.request_reset("+79995555555")

        self.assertEqual(request.status_code, 202, request.text)
        self.assertEqual(
            set(request.json()),
            {"request_id", "expires_at", "delivery_channel"},
        )
        self.assertNotIn("000000", sms._mock_sender.messages[-1]["text"])
        with self.Session() as db:
            challenge = db.query(RegistrationChallenge).one()
            self.assertIsNone(challenge.user_id)
            self.assertIsNone(challenge.code_hash)

        confirm = self.confirm_reset(request.json()["request_id"])
        self.assertEqual(confirm.status_code, 422, confirm.text)
        self.assertEqual(confirm.json()["detail"]["code"], "invalid_code")

    def test_weak_password_does_not_consume_request(self):
        self.add_performer("+79991234567")
        request = self.request_reset().json()

        weak = self.confirm_reset(request["request_id"], password="short")
        self.assertEqual(weak.status_code, 422, weak.text)
        self.assertEqual(weak.json()["detail"]["code"], "weak_password")
        with self.Session() as db:
            self.assertEqual(db.query(RegistrationChallenge).one().status, "issued")

        valid = self.confirm_reset(request["request_id"])
        self.assertEqual(valid.status_code, 204, valid.text)

    def test_expired_and_unknown_requests_return_gone(self):
        unknown = self.confirm_reset(str(uuid4()))
        self.assertEqual(unknown.status_code, 410, unknown.text)
        self.assertEqual(unknown.json()["detail"]["code"], "reset_request_expired")

        self.add_performer("+79991234567")
        request = self.request_reset().json()
        with self.Session() as db:
            challenge = db.query(RegistrationChallenge).one()
            challenge.expires_at = utcnow() - timedelta(seconds=1)
            db.commit()
        expired = self.confirm_reset(request["request_id"])
        self.assertEqual(expired.status_code, 410, expired.text)
        self.assertEqual(expired.json()["detail"]["code"], "reset_request_expired")

    def test_wrong_code_attempts_are_limited(self):
        self.add_performer("+79991234567")
        request = self.request_reset().json()

        responses = [
            self.confirm_reset(request["request_id"], code="111111"),
            self.confirm_reset(request["request_id"], code="222222"),
            self.confirm_reset(request["request_id"], code="333333"),
            self.confirm_reset(request["request_id"], code="000000"),
        ]

        self.assertEqual([item.status_code for item in responses[:3]], [422, 422, 422])
        self.assertEqual(responses[3].status_code, 429, responses[3].text)
        self.assertEqual(responses[3].json()["detail"]["code"], "too_many_attempts")

    def test_sms_limit_is_shared_with_registration(self):
        now = utcnow()
        with self.Session() as db:
            for _ in range(3):
                db.add(
                    OtpSmsDelivery(
                        id=str(uuid4()),
                        phone_hash=phone_hash("+79991234567"),
                        purpose="registration",
                        status="sent",
                        reserved_at=now - timedelta(hours=1),
                    )
                )
            db.commit()
        calls = []
        original = auth_flows.send_otp_sms
        auth_flows.send_otp_sms = lambda *args: calls.append(args)
        self.addCleanup(setattr, auth_flows, "send_otp_sms", original)

        response = self.request_reset("89991234567")

        self.assertEqual(response.status_code, 429, response.text)
        self.assertEqual(response.json()["detail"]["code"], "sms_limit_exceeded")
        self.assertIn("Retry-After", response.headers)
        self.assertEqual(calls, [])

    def test_provider_timeout_keeps_pending_request(self):
        self.add_performer("+79991234567")

        def timeout(*args, **kwargs):
            raise SmsProviderUnavailable("timeout")

        original = auth_flows.send_otp_sms
        auth_flows.send_otp_sms = timeout
        self.addCleanup(setattr, auth_flows, "send_otp_sms", original)

        response = self.request_reset()

        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["detail"]["code"], "sms_provider_unavailable")
        with self.Session() as db:
            self.assertEqual(db.query(OtpSmsDelivery).one().status, "pending")


if __name__ == "__main__":
    unittest.main()
