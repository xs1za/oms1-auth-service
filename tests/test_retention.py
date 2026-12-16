import unittest
from datetime import timedelta
from uuid import uuid4

from app.access import utcnow
from app.models import (
    OtpSmsDelivery,
    RefreshToken,
    RegistrationChallenge,
    RegistrationTicket,
)
from app.retention import purge_expired
from support import AuthApiTestCase


class RetentionTestCase(AuthApiTestCase):
    def test_purge_removes_expired_rows_and_keeps_live_ones(self):
        now = utcnow()
        user = self.add_performer("+79990000000")
        with self.Session() as db:
            challenge_old = RegistrationChallenge(
                id=str(uuid4()),
                purpose="registration",
                phone_hash="hash-old",
                phone_encrypted="v1:old",
                status="expired",
                attempts=0,
                expires_at=now - timedelta(days=8),
                resend_available_at=now - timedelta(days=8),
                created_at=now - timedelta(days=8),
            )
            challenge_live = RegistrationChallenge(
                id=str(uuid4()),
                purpose="registration",
                phone_hash="hash-live",
                phone_encrypted="v1:live",
                status="issued",
                attempts=0,
                expires_at=now + timedelta(minutes=5),
                resend_available_at=now,
                created_at=now,
            )
            db.add_all([challenge_old, challenge_live])
            db.flush()
            db.add_all(
                [
                    RegistrationTicket(
                        id=str(uuid4()),
                        challenge_id=challenge_old.id,
                        ticket_hash="ticket-old",
                        phone_hash="hash-old",
                        phone_encrypted="v1:old",
                        status="consumed",
                        expires_at=now - timedelta(days=8),
                        created_at=now - timedelta(days=8),
                    ),
                    RegistrationTicket(
                        id=str(uuid4()),
                        challenge_id=challenge_live.id,
                        ticket_hash="ticket-live",
                        phone_hash="hash-live",
                        phone_encrypted="v1:live",
                        status="issued",
                        expires_at=now + timedelta(minutes=5),
                        created_at=now,
                    ),
                    RefreshToken(
                        id=str(uuid4()),
                        user_id=user.id,
                        token_hash="refresh-old",
                        family_id=str(uuid4()),
                        expires_at=now - timedelta(seconds=1),
                        created_at=now - timedelta(days=31),
                    ),
                    RefreshToken(
                        id=str(uuid4()),
                        user_id=user.id,
                        token_hash="refresh-live",
                        family_id=str(uuid4()),
                        expires_at=now + timedelta(days=1),
                        created_at=now,
                    ),
                    OtpSmsDelivery(
                        id=str(uuid4()),
                        phone_hash="hash-old",
                        purpose="registration",
                        status="sent",
                        reserved_at=now - timedelta(hours=49),
                    ),
                    OtpSmsDelivery(
                        id=str(uuid4()),
                        phone_hash="hash-live",
                        purpose="registration",
                        status="sent",
                        reserved_at=now - timedelta(hours=1),
                    ),
                ]
            )
            db.commit()

        with self.Session() as db:
            deleted = purge_expired(db, now=now)
            db.commit()

        self.assertEqual(
            deleted,
            {
                "refresh_tokens": 1,
                "otp_sms_deliveries": 1,
                "registration_tickets": 1,
                "registration_challenges": 1,
            },
        )
        with self.Session() as db:
            self.assertEqual([row.ticket_hash for row in db.query(RegistrationTicket).all()], ["ticket-live"])
            self.assertEqual([row.phone_hash for row in db.query(RegistrationChallenge).all()], ["hash-live"])
            self.assertEqual([row.token_hash for row in db.query(RefreshToken).all()], ["refresh-live"])
            self.assertEqual([row.phone_hash for row in db.query(OtpSmsDelivery).all()], ["hash-live"])


if __name__ == "__main__":
    unittest.main()
