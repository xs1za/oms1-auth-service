"""Registration, password-reset and session flows for OMS1."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable
from uuid import uuid4

from fastapi import status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import metrics
from app.access import (
    REQUIRED_CONSENT_CODES,
    as_aware,
    api_error,
    bump_auth_version,
    iso,
    roles_for,
    utcnow,
)
from app.models import (
    AccessRoleAssignment,
    RegistrationChallenge,
    RegistrationTicket,
    User,
    UserConsent,
    UserLoginMethod,
)
from app.otp import (
    code_hash,
    decrypt_phone,
    encrypt_phone,
    generate_otp_code,
    hash_token,
    normalize_phone,
    phone_hash,
    registration_ticket_value,
)
from app.otp_limiter import (
    RetryTooSoon,
    SmsLimitExceeded,
    mark_failed,
    mark_sent,
    reserve_sms_slot,
)
from app.people_client import (
    PeopleServiceConflict,
    PeopleServiceUnavailable,
    PeopleServiceValidationError,
    register_person,
)
from app.security import password_context
from app.sessions import issue_refresh_token, revoke_all_refresh_tokens
from app.settings import settings
from app.sms import (
    SmsExplicitReject,
    SmsProviderUnavailable,
    password_reset_sms_text,
    registration_sms_text,
    send_otp_sms,
)


@dataclass(frozen=True)
class RegistrationOutcome:
    user: User
    performer: dict
    refresh_token: str
    refresh_expires_at: datetime


@dataclass(frozen=True)
class ConsentValue:
    code: str
    version: str


def find_user_by_phone(db: Session, phone: str) -> User | None:
    moment = utcnow()
    methods = (
        db.query(UserLoginMethod)
        .filter(
            UserLoginMethod.identifier == phone,
            UserLoginMethod.verified_at.isnot(None),
            (UserLoginMethod.valid_to.is_(None)) | (UserLoginMethod.valid_to > moment),
        )
        .order_by(UserLoginMethod.verified_at.desc())
        .all()
    )
    for method in methods:
        user = db.query(User).filter(User.id == method.user_id).one_or_none()
        if user is not None and user.is_active and user.merged_into_user_id is None:
            return user
    return None


def _cooldown_until(db: Session, phone_hash_value: str, now: datetime) -> datetime | None:
    challenge = (
        db.query(RegistrationChallenge)
        .filter(
            RegistrationChallenge.phone_hash == phone_hash_value,
            RegistrationChallenge.purpose == "registration",
            RegistrationChallenge.status.in_(("issued", "account_exists")),
        )
        .order_by(RegistrationChallenge.created_at.desc())
        .first()
    )
    if challenge is None:
        return None
    if as_aware(challenge.expires_at) <= now:
        return None
    resend_at = as_aware(challenge.resend_available_at)
    return resend_at if resend_at > now else None


def _deliver_sms(
    db: Session,
    delivery_id: str,
    challenge: RegistrationChallenge | None,
    phone: str,
    text: str,
) -> None:
    try:
        result = send_otp_sms(phone, text)
    except SmsExplicitReject as exc:
        metrics.record_provider_error(exc.error_code)
        mark_failed(delivery_id, exc.error_code, session=db)
        if challenge is not None:
            challenge.status = "expired"
            db.commit()
        raise api_error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "sms_provider_unavailable",
            "SMS-провайдер недоступен",
        ) from None
    except SmsProviderUnavailable as exc:
        metrics.record_provider_error(exc.error_class)
        if challenge is not None:
            # The client never received the code, so the challenge is unusable.
            # The delivery row stays pending and still consumes the SMS budget.
            challenge.status = "expired"
            db.commit()
        raise api_error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "sms_provider_unavailable",
            "SMS-провайдер недоступен",
        ) from None
    mark_sent(delivery_id, result.provider_message_id, session=db)


def _sms_limit_error(exc: SmsLimitExceeded):
    return api_error(
        status.HTTP_429_TOO_MANY_REQUESTS,
        "sms_limit_exceeded",
        "Лимит отправки SMS исчерпан",
        headers={"Retry-After": str(exc.retry_after_seconds)},
    )


def _retry_too_soon_error(exc: RetryTooSoon):
    return api_error(
        status.HTTP_429_TOO_MANY_REQUESTS,
        "retry_too_soon",
        "Повторная отправка доступна позже",
        headers={"Retry-After": str(exc.retry_after_seconds)},
    )


def normalize_locale(raw: str | None) -> str:
    if raw is None or not raw.strip():
        return "ru-RU"
    candidate = raw.strip()
    if candidate.lower() == "ru-ru":
        return "ru-RU"
    raise api_error(
        status.HTTP_422_UNPROCESSABLE_ENTITY,
        "validation_error",
        "Неподдерживаемая локаль",
    )


def start_registration(db: Session, phone_raw: str, locale_raw: str | None = None) -> dict:
    phone = normalize_phone(phone_raw)
    if phone is None:
        raise api_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_phone",
            "Некорректный номер телефона",
        )
    locale = normalize_locale(locale_raw)
    now = utcnow()
    phone_digest = phone_hash(phone)
    existing = find_user_by_phone(db, phone)
    cooldown = _cooldown_until(db, phone_digest, now)

    try:
        delivery = reserve_sms_slot(
            phone_digest,
            "registration",
            now=now,
            session=db,
            commit=False,
            not_before=cooldown,
        )
    except SmsLimitExceeded as exc:
        db.rollback()
        raise _sms_limit_error(exc) from None
    except RetryTooSoon as exc:
        db.rollback()
        raise _retry_too_soon_error(exc) from None

    challenge_id = str(uuid4())
    code = None if existing is not None else generate_otp_code()
    challenge = RegistrationChallenge(
        id=challenge_id,
        purpose="registration",
        phone_hash=phone_digest,
        phone_encrypted=encrypt_phone(phone),
        user_id=existing.id if existing is not None else None,
        code_hash=None if code is None else code_hash(challenge_id, code),
        status="account_exists" if existing is not None else "issued",
        attempts=0,
        expires_at=now + timedelta(seconds=int(settings.otp_challenge_ttl_seconds)),
        resend_available_at=now + timedelta(seconds=int(settings.otp_resend_cooldown_seconds)),
        created_at=now,
    )
    db.add(challenge)
    db.commit()
    metrics.record_reserved("registration")

    _deliver_sms(
        db,
        delivery.id,
        challenge,
        phone,
        registration_sms_text(code, existing is not None, locale),
    )
    return {
        "challenge_id": challenge.id,
        "expires_at": iso(challenge.expires_at),
        "retry_after_seconds": int(settings.otp_resend_cooldown_seconds),
        "delivery_channel": "sms",
    }


def _ticket_payload(ticket: RegistrationTicket) -> dict:
    try:
        phone = decrypt_phone(ticket.phone_encrypted)
    except ValueError:
        raise api_error(
            status.HTTP_410_GONE,
            "registration_ticket_expired",
            "Срок регистрации истёк",
        ) from None
    return {
        "registration_ticket": registration_ticket_value(ticket.id),
        "expires_at": iso(ticket.expires_at),
        "phone": phone,
    }


def confirm_registration(db: Session, challenge_id: str, code: str) -> dict:
    now = utcnow()
    challenge = (
        db.query(RegistrationChallenge)
        .filter(
            RegistrationChallenge.id == challenge_id,
            RegistrationChallenge.purpose == "registration",
        )
        .with_for_update()
        .one_or_none()
    )
    if challenge is None:
        raise api_error(
            status.HTTP_410_GONE,
            "registration_challenge_expired",
            "Срок подтверждения телефона истёк",
        )

    if challenge.status == "verified":
        ticket = (
            db.query(RegistrationTicket)
            .filter(
                RegistrationTicket.challenge_id == challenge.id,
                RegistrationTicket.status.in_(("issued", "person_created")),
            )
            .order_by(RegistrationTicket.created_at.desc())
            .first()
        )
        if ticket is not None and as_aware(ticket.expires_at) > now:
            return _ticket_payload(ticket)
        raise api_error(
            status.HTTP_410_GONE,
            "registration_challenge_expired",
            "Срок подтверждения телефона истёк",
        )

    if (
        as_aware(challenge.expires_at) <= now
        or challenge.status in {"consumed", "expired"}
    ):
        raise api_error(
            status.HTTP_410_GONE,
            "registration_challenge_expired",
            "Срок подтверждения телефона истёк",
        )

    if challenge.status == "account_exists" or challenge.code_hash is None:
        raise api_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_code",
            "Неверный код подтверждения",
        )

    if int(challenge.attempts or 0) >= int(settings.otp_max_attempts):
        raise api_error(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too_many_attempts",
            "Превышено число попыток ввода кода",
        )

    if not hmac.compare_digest(challenge.code_hash, code_hash(challenge.id, code)):
        challenge.attempts = int(challenge.attempts or 0) + 1
        db.commit()
        raise api_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_code",
            "Неверный код подтверждения",
        )

    ticket = RegistrationTicket(
        id=str(uuid4()),
        challenge_id=challenge.id,
        ticket_hash="",
        phone_hash=challenge.phone_hash,
        phone_encrypted=challenge.phone_encrypted,
        status="issued",
        expires_at=now + timedelta(seconds=int(settings.registration_ticket_ttl_seconds)),
        created_at=now,
    )
    ticket.ticket_hash = hash_token(registration_ticket_value(ticket.id))
    challenge.status = "verified"
    db.add(ticket)
    db.commit()
    return _ticket_payload(ticket)


def _validate_password(password: str) -> None:
    length = len(password or "")
    if length < 8 or length > 128:
        raise api_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "weak_password",
            "Пароль должен содержать от 8 до 128 символов",
        )


def _accepted_consents(consents: Iterable) -> list[ConsentValue]:
    accepted: dict[tuple[str, str], bool] = {}
    for consent in consents or []:
        key = (consent.code, consent.version)
        accepted[key] = accepted.get(key, False) or bool(consent.accepted)
    values = [
        ConsentValue(code=code, version=version)
        for (code, version), is_accepted in accepted.items()
        if is_accepted
    ]
    accepted_codes = {value.code for value in values}
    for required in REQUIRED_CONSENT_CODES:
        if required not in accepted_codes:
            raise api_error(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "consent_required",
                "Необходимо принять обязательные согласия",
            )
    return values


def _load_ticket(db: Session, raw_ticket: str) -> RegistrationTicket | None:
    return (
        db.query(RegistrationTicket)
        .filter(RegistrationTicket.ticket_hash == hash_token(raw_ticket))
        .one_or_none()
    )


def _display_name(last_name: str, first_name: str) -> str:
    return f"{first_name.strip()} {last_name.strip()}".strip()


def _registration_user(db: Session, phone: str, person_id: int) -> User | None:
    user = (
        db.query(User)
        .filter(
            User.person_id == person_id,
            User.merged_into_user_id.is_(None),
        )
        .one_or_none()
    )
    if user is not None:
        if user.username != phone:
            raise api_error(
                status.HTTP_409_CONFLICT,
                "registration_incomplete",
                "Персона уже связана с другой учетной записью",
            )
        return user
    candidate = (
        db.query(User)
        .filter(User.username == phone, User.merged_into_user_id.is_(None))
        .one_or_none()
    )
    if candidate is not None and candidate.person_id != person_id:
        raise api_error(
            status.HTTP_409_CONFLICT,
            "registration_incomplete",
            "Номер уже связан с другой учетной записью",
        )
    return candidate


def _create_registration_user(
    db: Session,
    phone: str,
    password: str,
    last_name: str,
    first_name: str,
    consents: list[ConsentValue],
    person_id: int,
    now: datetime,
) -> User:
    user = User(
        id=str(uuid4()),
        person_id=person_id,
        username=phone,
        password_hash=password_context.hash(password),
        display_name=_display_name(last_name, first_name),
        name_version=1,
        is_active=True,
        scopes=[],
        auth_version=1,
        created_at=now,
        updated_at=now,
    )
    db.add(user)
    db.flush()

    db.add(
        UserLoginMethod(
            id=str(uuid4()),
            user_id=user.id,
            method_type="phone",
            identifier=phone,
            verified_at=now,
            valid_from=now,
            created_at=now,
            updated_at=now,
        )
    )
    for consent in consents:
        db.add(
            UserConsent(
                id=str(uuid4()),
                user_id=user.id,
                consent_code=consent.code,
                version=consent.version,
                accepted_at=now,
                accepted_by_user_id=user.id,
            )
        )
    db.add(
        AccessRoleAssignment(
            id=str(uuid4()),
            user_id=user.id,
            role_code="performer",
            valid_from=now,
            valid_to=None,
            status="active",
            reason="Performer self-registration",
            granted_at=now,
        )
    )
    db.flush()
    return user


def complete_registration(
    db: Session,
    ticket_value: str,
    password: str,
    last_name: str,
    first_name: str,
    middle_name: str | None,
    gender: str | None,
    email: str | None,
    consents: Iterable,
) -> RegistrationOutcome:
    now = utcnow()
    _validate_password(password)
    accepted_consents = _accepted_consents(consents)

    ticket = _load_ticket(db, ticket_value)
    if ticket is None:
        raise api_error(
            status.HTTP_410_GONE,
            "registration_ticket_expired",
            "Срок регистрации истёк",
        )
    if ticket.status == "consumed":
        raise api_error(
            status.HTTP_409_CONFLICT,
            "registration_already_completed",
            "Регистрация уже завершена",
        )
    if as_aware(ticket.expires_at) <= now:
        raise api_error(
            status.HTTP_410_GONE,
            "registration_ticket_expired",
            "Срок регистрации истёк",
        )
    if ticket.status == "person_created" and ticket.person_id is None:
        raise api_error(
            status.HTTP_409_CONFLICT,
            "registration_incomplete",
            "Регистрация не завершена",
        )

    try:
        phone = decrypt_phone(ticket.phone_encrypted)
    except ValueError:
        raise api_error(
            status.HTTP_410_GONE,
            "registration_ticket_expired",
            "Срок регистрации истёк",
        ) from None

    if ticket.status == "person_created":
        # The person already exists in OMS2: finish the local part without
        # calling OMS2 again, so an OMS2 outage cannot block the retry.
        person_id = int(ticket.person_id)
        performer = dict(ticket.performer_summary or {})
    else:
        try:
            person = register_person(
                ticket.id,
                surname=last_name,
                firstname=first_name,
                patronymic=middle_name,
                gender=gender,
                phone=phone,
                email=email,
            )
        except PeopleServiceUnavailable as exc:
            raise api_error(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "people_service_unavailable",
                "Сервис регистрации недоступен",
            ) from exc
        except PeopleServiceConflict as exc:
            raise api_error(
                status.HTTP_409_CONFLICT,
                "registration_incomplete",
                "Регистрация не завершена",
            ) from exc
        except PeopleServiceValidationError as exc:
            raise api_error(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "validation_error",
                "Данные регистрации отклонены",
            ) from exc

        db.query(RegistrationTicket).filter(
            RegistrationTicket.id == ticket.id,
            RegistrationTicket.status == "issued",
        ).update(
            {
                RegistrationTicket.status: "person_created",
                RegistrationTicket.person_id: person.person_id,
                RegistrationTicket.performer_summary: person.performer,
            },
            synchronize_session=False,
        )
        db.commit()
        db.refresh(ticket)

        if ticket.person_id is None:
            raise api_error(
                status.HTTP_409_CONFLICT,
                "registration_incomplete",
                "Регистрация не завершена",
            )
        if int(ticket.person_id) != int(person.person_id):
            raise api_error(
                status.HTTP_409_CONFLICT,
                "registration_incomplete",
                "Регистрация не завершена",
            )
        person_id = int(ticket.person_id)
        performer = dict(ticket.performer_summary or person.performer)

    user = _registration_user(db, phone, person_id)
    if user is None:
        try:
            user = _create_registration_user(
                db,
                phone,
                password,
                last_name,
                first_name,
                accepted_consents,
                person_id,
                now,
            )
        except IntegrityError:
            db.rollback()
            user = _registration_user(db, phone, person_id)
            if user is None:
                raise api_error(
                    status.HTTP_409_CONFLICT,
                    "registration_incomplete",
                    "Регистрация не завершена",
                ) from None

    existing_role = (
        db.query(AccessRoleAssignment)
        .filter(
            AccessRoleAssignment.user_id == user.id,
            AccessRoleAssignment.role_code == "performer",
            AccessRoleAssignment.status == "active",
        )
        .first()
    )
    if existing_role is None:
        db.add(
            AccessRoleAssignment(
                id=str(uuid4()),
                user_id=user.id,
                role_code="performer",
                valid_from=now,
                status="active",
                reason="Performer self-registration",
                granted_at=now,
            )
        )
        bump_auth_version(user)
        db.flush()

    refresh_value, refresh_row = issue_refresh_token(db, user.id, now=now)
    consumed = (
        db.query(RegistrationTicket)
        .filter(
            RegistrationTicket.id == ticket.id,
            RegistrationTicket.status != "consumed",
        )
        .update(
            {
                RegistrationTicket.status: "consumed",
                RegistrationTicket.consumed_at: now,
            },
            synchronize_session=False,
        )
    )
    if consumed == 0:
        db.rollback()
        raise api_error(
            status.HTTP_409_CONFLICT,
            "registration_already_completed",
            "Регистрация уже завершена",
        )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise api_error(
            status.HTTP_409_CONFLICT,
            "registration_incomplete",
            "Регистрация не завершена",
        ) from None

    if "performer" not in roles_for(db, user):
        raise api_error(
            status.HTTP_409_CONFLICT,
            "registration_incomplete",
            "Регистрация не завершена",
        )

    metrics.record_registration("completed")
    return RegistrationOutcome(
        user=user,
        performer=performer,
        refresh_token=refresh_value,
        refresh_expires_at=as_aware(refresh_row.expires_at),
    )


def start_password_reset(db: Session, phone_raw: str) -> dict:
    phone = normalize_phone(phone_raw)
    if phone is None:
        raise api_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_phone",
            "Некорректный номер телефона",
        )
    now = utcnow()
    phone_digest = phone_hash(phone)
    user = find_user_by_phone(db, phone)

    try:
        delivery = reserve_sms_slot(
            phone_digest,
            "password_reset",
            now=now,
            session=db,
            commit=False,
        )
    except SmsLimitExceeded as exc:
        db.rollback()
        raise _sms_limit_error(exc) from None

    challenge_id = str(uuid4())
    code = generate_otp_code() if user is not None else None
    challenge = RegistrationChallenge(
        id=challenge_id,
        purpose="password_reset",
        phone_hash=phone_digest,
        phone_encrypted=encrypt_phone(phone),
        user_id=user.id if user is not None else None,
        code_hash=None if code is None else code_hash(challenge_id, code),
        status="issued",
        attempts=0,
        expires_at=now + timedelta(seconds=int(settings.otp_reset_ttl_seconds)),
        resend_available_at=now,
        created_at=now,
    )
    db.add(challenge)
    db.commit()
    metrics.record_reserved("password_reset")

    _deliver_sms(
        db,
        delivery.id,
        challenge,
        phone,
        password_reset_sms_text(code, user is not None),
    )
    return {
        "request_id": challenge.id,
        "expires_at": iso(challenge.expires_at),
        "delivery_channel": "sms",
    }


def confirm_password_reset(
    db: Session,
    request_id: str,
    code: str,
    new_password: str,
) -> None:
    now = utcnow()
    challenge = (
        db.query(RegistrationChallenge)
        .filter(
            RegistrationChallenge.id == request_id,
            RegistrationChallenge.purpose == "password_reset",
        )
        .with_for_update()
        .one_or_none()
    )
    if (
        challenge is None
        or as_aware(challenge.expires_at) <= now
        or challenge.status in {"consumed", "expired"}
    ):
        raise api_error(
            status.HTTP_410_GONE,
            "reset_request_expired",
            "Срок восстановления пароля истёк",
        )

    if int(challenge.attempts or 0) >= int(settings.otp_max_attempts):
        raise api_error(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "too_many_attempts",
            "Превышено число попыток ввода кода",
        )

    if challenge.code_hash is None:
        challenge.attempts = int(challenge.attempts or 0) + 1
        db.commit()
        raise api_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_code",
            "Неверный код подтверждения",
        )

    if not hmac.compare_digest(challenge.code_hash, code_hash(challenge.id, code)):
        challenge.attempts = int(challenge.attempts or 0) + 1
        db.commit()
        raise api_error(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            "invalid_code",
            "Неверный код подтверждения",
        )

    _validate_password(new_password)
    user = db.query(User).filter(User.id == challenge.user_id).one_or_none()
    if user is None or not user.is_active or user.merged_into_user_id is not None:
        raise api_error(
            status.HTTP_410_GONE,
            "reset_request_expired",
            "Срок восстановления пароля истёк",
        )

    user.password_hash = password_context.hash(new_password)
    bump_auth_version(user)
    revoke_all_refresh_tokens(db, user.id, now)
    challenge.status = "consumed"
    challenge.consumed_at = now
    db.commit()
