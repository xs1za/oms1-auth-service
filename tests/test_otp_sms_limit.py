import unittest
from datetime import timedelta
from uuid import uuid4

from app import auth_flows
from app.access import utcnow
from app.models import OtpSmsDelivery, RegistrationChallenge
from app.otp import normalize_phone, phone_hash
from app.otp_limiter import (
    SmsLimitExceeded,
    reserve_sms_slot,
    retry_after_seconds,
)
from app.otp_limiter import SMS_WINDOW
from app.settings import settings
from app.sms import SmsExplicitReject, SmsProviderUnavailable
from support import AuthApiTestCase


class PhoneNormalizationTestCase(unittest.TestCase):
    def test_same_number_in_different_formats_has_one_hash(self):
        formats = ["+79991234567", "89991234567", "79991234567", "+7 (999) 123-45-67"]
        hashes = {phone_hash(normalize_phone(value)) for value in formats}
        self.assertEqual(hashes, {phone_hash("+79991234567")})

    def test_invalid_phone_is_rejected(self):
        for value in [
            "123",
            "abc",
            "+7",
            "",
            "+7abc9991234567",
            "+447911123456",
            "+1234567890",
            "+799912345678",
            "+89991234567",
        ]:
            self.assertIsNone(normalize_phone(value), value)

    def test_repeated_digits_without_plus_are_normalized_to_russian_e164(self):
        self.assertEqual(normalize_phone("9991234567"), "+79991234567")


class SmsLimiterTestCase(AuthApiTestCase):
    def test_retry_after_uses_oldest_counted_delivery(self):
        now = utcnow()
        oldest = now - timedelta(hours=1)
        self.assertEqual(retry_after_seconds(oldest, now), 23 * 3600)

    def test_phone_limit_counts_pending_and_sent_only(self):
        phone = phone_hash("+79991234567")
        now = utcnow()
        with self.Session() as db:
            for status_value in ("pending", "sent", "failed"):
                db.add(
                    OtpSmsDelivery(
                        id=str(uuid4()),
                        phone_hash=phone,
                        purpose="registration",
                        status=status_value,
                        reserved_at=now - timedelta(hours=2),
                    )
                )
            db.commit()

        with self.Session() as db:
            slot = reserve_sms_slot(phone, "password_reset", now=now, session=db)
            self.assertTrue(slot.id)
        with self.Session() as db:
            with self.assertRaises(SmsLimitExceeded) as raised:
                reserve_sms_slot(phone, "password_reset", now=now, session=db)
        self.assertEqual(raised.exception.reason, "phone")
        self.assertGreater(raised.exception.retry_after_seconds, 20 * 3600)

    def test_delivery_outside_window_does_not_count(self):
        phone = phone_hash("+79991234567")
        now = utcnow()
        with self.Session() as db:
            for _ in range(3):
                db.add(
                    OtpSmsDelivery(
                        id=str(uuid4()),
                        phone_hash=phone,
                        purpose="registration",
                        status="sent",
                        reserved_at=now - SMS_WINDOW - timedelta(minutes=1),
                    )
                )
            db.commit()

        with self.Session() as db:
            slot = reserve_sms_slot(phone, "registration", now=now, session=db)
            self.assertTrue(slot.id)

    def test_global_limit_blocks_any_phone(self):
        settings.otp_sms_global_daily_limit = 2
        now = utcnow()
        with self.Session() as db:
            for index in range(2):
                db.add(
                    OtpSmsDelivery(
                        id=str(uuid4()),
                        phone_hash=phone_hash(f"+7999000000{index}"),
                        purpose="registration",
                        status="sent",
                        reserved_at=now - timedelta(minutes=10 - index),
                    )
                )
            db.commit()

        with self.assertRaises(SmsLimitExceeded) as raised:
            with self.Session() as db:
                reserve_sms_slot(
                    phone_hash("+79995555555"),
                    "registration",
                    now=now,
                    session=db,
                )
        self.assertEqual(raised.exception.reason, "global")
        self.assertGreater(raised.exception.retry_after_seconds, 23 * 3600)

    def test_api_returns_429_and_skips_provider_when_phone_limit_is_exhausted(self):
        phone = phone_hash("+79991234567")
        now = utcnow()
        with self.Session() as db:
            for _ in range(3):
                db.add(
                    OtpSmsDelivery(
                        id=str(uuid4()),
                        phone_hash=phone,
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

        response = self.start_registration("89991234567")

        self.assertEqual(response.status_code, 429, response.text)
        self.assertEqual(response.json()["detail"]["code"], "sms_limit_exceeded")
        self.assertEqual(response.json()["detail"]["message"], "Лимит отправки SMS исчерпан")
        retry_after = int(response.headers["Retry-After"])
        self.assertGreater(retry_after, 23 * 3600 - 60)
        self.assertEqual(calls, [])
        with self.Session() as db:
            self.assertEqual(db.query(RegistrationChallenge).count(), 0)

    def test_global_limit_returns_429_without_provider_call(self):
        settings.otp_sms_global_daily_limit = 1
        now = utcnow()
        with self.Session() as db:
            db.add(
                OtpSmsDelivery(
                    id=str(uuid4()),
                    phone_hash=phone_hash("+79990000001"),
                    purpose="password_reset",
                    status="pending",
                    reserved_at=now - timedelta(hours=2),
                )
            )
            db.commit()
        calls = []
        original = auth_flows.send_otp_sms
        auth_flows.send_otp_sms = lambda *args: calls.append(args)
        self.addCleanup(setattr, auth_flows, "send_otp_sms", original)

        response = self.start_registration("+79995555555")

        self.assertEqual(response.status_code, 429, response.text)
        self.assertEqual(response.json()["detail"]["code"], "sms_limit_exceeded")
        self.assertIn("Retry-After", response.headers)
        self.assertEqual(calls, [])

    def test_provider_timeout_keeps_pending_row_and_returns_503(self):
        def timeout(*args, **kwargs):
            raise SmsProviderUnavailable("timeout")

        original = auth_flows.send_otp_sms
        auth_flows.send_otp_sms = timeout
        self.addCleanup(setattr, auth_flows, "send_otp_sms", original)

        response = self.start_registration()

        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["detail"]["code"], "sms_provider_unavailable")
        with self.Session() as db:
            delivery = db.query(OtpSmsDelivery).one()
            self.assertEqual(delivery.status, "pending")
            self.assertIsNone(delivery.sent_at)
            challenge = db.query(RegistrationChallenge).one()
            self.assertEqual(challenge.status, "expired")
            challenge_id = challenge.id
        retry = self.confirm_registration(challenge_id)
        self.assertEqual(retry.status_code, 410, retry.text)
        self.assertEqual(retry.json()["detail"]["code"], "registration_challenge_expired")

    def test_explicit_provider_reject_frees_slot(self):
        def reject(*args, **kwargs):
            raise SmsExplicitReject("http_400")

        original = auth_flows.send_otp_sms
        auth_flows.send_otp_sms = reject
        self.addCleanup(setattr, auth_flows, "send_otp_sms", original)

        rejected = self.start_registration()

        self.assertEqual(rejected.status_code, 503, rejected.text)
        self.assertEqual(rejected.json()["detail"]["code"], "sms_provider_unavailable")
        with self.Session() as db:
            self.assertEqual(db.query(OtpSmsDelivery).one().status, "failed")
            self.assertEqual(db.query(RegistrationChallenge).one().status, "expired")

        auth_flows.send_otp_sms = original
        retry = self.start_registration()

        self.assertEqual(retry.status_code, 202, retry.text)
        with self.Session() as db:
            statuses = sorted(row.status for row in db.query(OtpSmsDelivery).all())
            self.assertEqual(statuses, ["failed", "sent"])

    def test_mock_provider_uses_fixed_code(self):
        start = self.start_registration()
        self.assertEqual(start.status_code, 202, start.text)
        from app import sms

        self.assertIn("000000", sms._mock_sender.messages[-1]["text"])

    def test_reserved_sms_metric_is_incremented_after_commit(self):
        from app.metrics import METRICS_REGISTRY

        before = METRICS_REGISTRY.get_sample_value(
            "oms1_otp_sms_reserved_total", {"purpose": "registration"}
        ) or 0.0

        start = self.start_registration()

        self.assertEqual(start.status_code, 202, start.text)
        after = METRICS_REGISTRY.get_sample_value(
            "oms1_otp_sms_reserved_total", {"purpose": "registration"}
        ) or 0.0
        self.assertEqual(after - before, 1.0)


if __name__ == "__main__":
    unittest.main()
