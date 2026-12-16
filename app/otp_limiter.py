"""Transactional OTP SMS slot reservation and rolling-window limits."""

from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.orm import Session

from app import metrics
from app.database import SessionLocal
from app.models import OtpSmsDelivery
from app.settings import settings

SMS_WINDOW = timedelta(hours=24)
PHONE_SMS_LIMIT = 3
GLOBAL_OTP_SMS_LOCK_KEY = 0x4F4D5331_4F545053
COUNTED_STATUSES = ("pending", "sent")


class SmsLimitExceeded(Exception):
    def __init__(self, reason: str, retry_after_seconds: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.retry_after_seconds = retry_after_seconds


class RetryTooSoon(Exception):
    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("retry_too_soon")
        self.retry_after_seconds = retry_after_seconds


@dataclass(frozen=True)
class ReservedDelivery:
    id: str
    phone_hash: str
    purpose: str
    reserved_at: datetime


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _now(now: datetime | None) -> datetime:
    return _aware(now) if now is not None else datetime.now(timezone.utc)


def advisory_key(value: str) -> int:
    digest = hashlib.sha256(value.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def phone_lock_key(phone_hash_value: str) -> int:
    return advisory_key(f"oms1:otp-sms:phone:{phone_hash_value}")


def acquire_phone_lock(db: Session, phone_hash_value: str) -> None:
    if db.get_bind().dialect.name != "postgresql":
        return
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": phone_lock_key(phone_hash_value)})


def _acquire_global_lock(db: Session) -> None:
    if db.get_bind().dialect.name != "postgresql":
        return
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": GLOBAL_OTP_SMS_LOCK_KEY})


def retry_after_seconds(oldest_reserved_at: datetime, now: datetime) -> int:
    remaining = (_aware(oldest_reserved_at) + SMS_WINDOW - now).total_seconds()
    return max(1, math.ceil(remaining))


def _counted_query(db: Session, window_start: datetime):
    return db.query(OtpSmsDelivery).filter(
        OtpSmsDelivery.status.in_(COUNTED_STATUSES),
        OtpSmsDelivery.reserved_at > window_start,
    )


def reserve_sms_slot(
    phone_hash_value: str,
    purpose: str,
    now: datetime | None = None,
    session: Session | None = None,
    commit: bool = True,
    not_before: datetime | None = None,
) -> ReservedDelivery:
    """Reserve one delivery slot, serialised by PostgreSQL advisory locks.

    The caller may pass an existing session to keep the reservation in the same
    short transaction as the challenge row.  The network call must happen only
    after this transaction is committed.
    """

    moment = _now(now)
    window_start = moment - SMS_WINDOW
    if session is None:
        with SessionLocal() as db:
            return reserve_sms_slot(
                phone_hash_value,
                purpose,
                now=moment,
                session=db,
                commit=True,
                not_before=not_before,
            )

    _acquire_global_lock(session)
    acquire_phone_lock(session, phone_hash_value)

    phone_query = _counted_query(session, window_start).filter(
        OtpSmsDelivery.phone_hash == phone_hash_value
    )
    if phone_query.count() >= PHONE_SMS_LIMIT:
        oldest = phone_query.order_by(OtpSmsDelivery.reserved_at).first()
        metrics.record_limited("phone")
        raise SmsLimitExceeded("phone", retry_after_seconds(oldest.reserved_at, moment))

    global_limit = settings.effective_otp_sms_global_daily_limit
    global_query = _counted_query(session, window_start)
    if global_query.count() >= global_limit:
        oldest = global_query.order_by(OtpSmsDelivery.reserved_at).first()
        metrics.record_limited("global")
        raise SmsLimitExceeded("global", retry_after_seconds(oldest.reserved_at, moment))

    if not_before is not None and moment < _aware(not_before):
        remaining = (_aware(not_before) - moment).total_seconds()
        raise RetryTooSoon(max(1, math.ceil(remaining)))

    delivery = OtpSmsDelivery(
        id=str(uuid4()),
        phone_hash=phone_hash_value,
        purpose=purpose,
        status="pending",
        reserved_at=moment,
    )
    session.add(delivery)
    if commit:
        session.commit()
        metrics.record_reserved(purpose)
    else:
        session.flush()
    return ReservedDelivery(
        id=delivery.id,
        phone_hash=delivery.phone_hash,
        purpose=delivery.purpose,
        reserved_at=_aware(delivery.reserved_at),
    )


def mark_sent(
    delivery_id: str,
    provider_message_id: str | None,
    now: datetime | None = None,
    session: Session | None = None,
) -> None:
    moment = _now(now)
    target = session or SessionLocal()
    try:
        delivery = target.query(OtpSmsDelivery).filter(OtpSmsDelivery.id == delivery_id).one_or_none()
        if delivery is None:
            return
        delivery.status = "sent"
        delivery.sent_at = moment
        delivery.provider_message_id = provider_message_id
        target.commit()
        metrics.record_sent(delivery.purpose)
    finally:
        if session is None:
            target.close()


def mark_failed(
    delivery_id: str,
    error_code: str,
    session: Session | None = None,
) -> None:
    target = session or SessionLocal()
    try:
        delivery = target.query(OtpSmsDelivery).filter(OtpSmsDelivery.id == delivery_id).one_or_none()
        if delivery is None:
            return
        delivery.status = "failed"
        delivery.error_code = error_code
        target.commit()
    finally:
        if session is None:
            target.close()
