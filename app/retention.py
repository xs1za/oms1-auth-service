"""Retention cleanup for expired auth artifacts.

Run explicitly (for example from a Kubernetes CronJob) after the retention
windows pass.  The cleanup keeps the rolling SMS window intact and preserves
reuse detection for tokens that are still within their lifetime.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.models import (
    OtpSmsDelivery,
    RefreshToken,
    RegistrationChallenge,
    RegistrationTicket,
)

SMS_RETENTION = timedelta(hours=48)
AUTH_RETENTION = timedelta(days=7)


def _now(value: datetime | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def purge_expired(
    db: Session,
    now: datetime | None = None,
    *,
    sms_retention: timedelta = SMS_RETENTION,
    auth_retention: timedelta = AUTH_RETENTION,
) -> dict[str, int]:
    """Delete rows that can no longer affect auth behavior.

    * refresh tokens are kept until their expiry so reuse of a revoked token
      still revokes the whole family;
    * OTP SMS deliveries are kept beyond the 24h rolling window;
    * tickets and challenges are deleted after expiry plus the auth retention
      period; tickets go first because they reference challenges.
    """

    moment = _now(now)
    sms_cutoff = moment - sms_retention
    auth_cutoff = moment - auth_retention

    deleted: dict[str, int] = {}
    deleted["refresh_tokens"] = (
        db.query(RefreshToken)
        .filter(RefreshToken.expires_at < moment)
        .delete(synchronize_session=False)
    )
    deleted["otp_sms_deliveries"] = (
        db.query(OtpSmsDelivery)
        .filter(OtpSmsDelivery.reserved_at < sms_cutoff)
        .delete(synchronize_session=False)
    )
    deleted["registration_tickets"] = (
        db.query(RegistrationTicket)
        .filter(RegistrationTicket.expires_at < auth_cutoff)
        .delete(synchronize_session=False)
    )
    deleted["registration_challenges"] = (
        db.query(RegistrationChallenge)
        .filter(RegistrationChallenge.expires_at < auth_cutoff)
        .delete(synchronize_session=False)
    )
    return deleted


def main() -> int:
    from app.database import SessionLocal

    with SessionLocal() as db:
        deleted = purge_expired(db)
        db.commit()
    print("retention purge:", deleted)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
