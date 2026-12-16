"""Internal OMS2 people registration client used by OMS1."""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from uuid import NAMESPACE_URL, uuid4, uuid5

from app import token_keys
from app.settings import settings

PEOPLE_REGISTRATION_PATH = "/api/v1/people/registration"
PEOPLE_REGISTRATION_SCOPE = "employees:register"


class PeopleServiceUnavailable(Exception):
    def __init__(self, error_class: str = "unavailable") -> None:
        super().__init__(error_class)
        self.error_class = error_class


class PeopleServiceConflict(Exception):
    pass


class PeopleServiceValidationError(Exception):
    pass


@dataclass(frozen=True)
class PersonRegistrationResult:
    person_id: int
    performer: dict


def idempotency_key_for_ticket(ticket_id: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"oms1:people:registration:{ticket_id}"))


def service_token_for_oms2() -> str:
    issued_at = datetime.now(timezone.utc)
    expires_at = issued_at + timedelta(seconds=int(settings.oms2_service_token_ttl_seconds))
    claims = {
        "iss": settings.jwt_issuer,
        "aud": "OMS2",
        "sub": "OMS1",
        "typ": "service",
        "scopes": [PEOPLE_REGISTRATION_SCOPE],
        "iat": int(issued_at.timestamp()),
        "exp": int(expires_at.timestamp()),
        "jti": str(uuid4()),
    }
    return token_keys.encode_access_token(claims)


def register_person(
    ticket_id: str,
    surname: str,
    firstname: str,
    patronymic: str | None,
    gender: str | None,
    phone: str,
    email: str | None,
) -> PersonRegistrationResult:
    body = json.dumps(
        {
            "surname": surname,
            "firstname": firstname,
            "patronymic": patronymic,
            "gender": gender,
            "phone": phone,
            "email": email,
        },
        ensure_ascii=False,
    ).encode("utf-8")
    request = urllib.request.Request(
        settings.oms2_base_url.rstrip("/") + PEOPLE_REGISTRATION_PATH,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {service_token_for_oms2()}",
            "Idempotency-Key": idempotency_key_for_ticket(ticket_id),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=settings.oms2_request_timeout_seconds) as response:
            raw = response.read().decode("utf-8") or "{}"
    except urllib.error.HTTPError as exc:
        if exc.code == 409:
            raise PeopleServiceConflict("idempotency_key_reuse") from None
        if exc.code == 422:
            raise PeopleServiceValidationError("validation_error") from None
        raise PeopleServiceUnavailable(error_class=f"http_{exc.code}") from None
    except (urllib.error.URLError, socket.timeout, TimeoutError) as exc:
        raise PeopleServiceUnavailable(error_class=type(exc).__name__) from None
    except OSError as exc:
        raise PeopleServiceUnavailable(error_class=type(exc).__name__) from None

    try:
        payload = json.loads(raw)
        person_id = int(payload["person_id"])
        performer = payload["performer"]
    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
        raise PeopleServiceUnavailable(error_class="invalid_response") from None
    if person_id <= 0 or not isinstance(performer, dict):
        raise PeopleServiceUnavailable(error_class="invalid_response")
    return PersonRegistrationResult(person_id=person_id, performer=performer)
