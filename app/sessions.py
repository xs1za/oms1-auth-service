"""Refresh-token storage, rotation and revocation."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from app import metrics
from app.models import RefreshToken, User
from app.settings import settings


class InvalidRefreshToken(Exception):
    pass


class RefreshTokenReused(Exception):
    pass


def _now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    return now if now.tzinfo else now.replace(tzinfo=timezone.utc)


def hash_refresh_token(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def issue_refresh_token(
    db: Session,
    user_id: str,
    family_id: str | None = None,
    now: datetime | None = None,
) -> tuple[str, RefreshToken]:
    moment = _now(now)
    raw_token = generate_refresh_token()
    row = RefreshToken(
        id=str(uuid4()),
        user_id=user_id,
        token_hash=hash_refresh_token(raw_token),
        family_id=family_id or str(uuid4()),
        expires_at=moment + timedelta(days=int(settings.refresh_token_ttl_days)),
        created_at=moment,
    )
    db.add(row)
    db.flush()
    return raw_token, row


def find_refresh_token(db: Session, raw_token: str) -> RefreshToken | None:
    return (
        db.query(RefreshToken)
        .filter(RefreshToken.token_hash == hash_refresh_token(raw_token))
        .one_or_none()
    )


def revoke_family(db: Session, family_id: str, now: datetime | None = None) -> int:
    moment = _now(now)
    return (
        db.query(RefreshToken)
        .filter(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .update({RefreshToken.revoked_at: moment}, synchronize_session=False)
    )


def revoke_all_refresh_tokens(db: Session, user_id: str, now: datetime | None = None) -> int:
    moment = _now(now)
    return (
        db.query(RefreshToken)
        .filter(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .update({RefreshToken.revoked_at: moment}, synchronize_session=False)
    )


def rotate_refresh_token(
    db: Session,
    raw_token: str,
    now: datetime | None = None,
) -> tuple[User, str, RefreshToken]:
    """Rotate a refresh token and return the user plus the new token row.

    Reuse of a revoked token revokes the whole family before raising.  The
    caller is responsible for committing the session after a successful
    rotation.
    """

    moment = _now(now)
    row = (
        db.query(RefreshToken)
        .filter(RefreshToken.token_hash == hash_refresh_token(raw_token))
        .with_for_update()
        .one_or_none()
    )
    if row is None:
        raise InvalidRefreshToken("unknown")
    if row.revoked_at is not None:
        metrics.REFRESH_REUSE.inc()
        revoke_family(db, row.family_id, moment)
        db.commit()
        raise RefreshTokenReused("reused")
    if row.expires_at is not None and _now(row.expires_at) <= moment:
        raise InvalidRefreshToken("expired")

    user = db.get(User, row.user_id)
    if user is None or not user.is_active or user.merged_into_user_id is not None:
        revoke_family(db, row.family_id, moment)
        db.commit()
        raise InvalidRefreshToken("inactive_user")

    row.revoked_at = moment
    new_raw, new_row = issue_refresh_token(db, user.id, family_id=row.family_id, now=moment)
    row.replaced_by_id = new_row.id
    return user, new_raw, new_row
