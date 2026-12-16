"""SMS delivery contract with a mock and a configurable HTTP provider."""

from __future__ import annotations

import json
import logging
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Protocol
from uuid import uuid4

from app.settings import settings

logger = logging.getLogger(__name__)

REGISTRATION_MESSAGE = "Код подтверждения регистрации: {code}. Никому не сообщайте код."
REGISTRATION_ACCOUNT_EXISTS_MESSAGE = (
    "Аккаунт с этим номером уже зарегистрирован. Войдите или восстановите пароль."
)
PASSWORD_RESET_MESSAGE = "Код восстановления пароля: {code}. Код действует 15 минут."
PASSWORD_RESET_UNKNOWN_MESSAGE = (
    "Если аккаунт с этим номером существует, вы получите код восстановления пароля."
)
SUPPORTED_LOCALES = ("ru-RU",)
DEFAULT_LOCALE = "ru-RU"
REGISTRATION_TEMPLATES = {
    "ru-RU": {
        "code": REGISTRATION_MESSAGE,
        "exists": REGISTRATION_ACCOUNT_EXISTS_MESSAGE,
    },
}


@dataclass(frozen=True)
class SmsSendResult:
    provider_message_id: str | None


class SmsExplicitReject(Exception):
    """The provider rejected the message before accepting it."""

    def __init__(self, error_code: str = "rejected") -> None:
        super().__init__(error_code)
        self.error_code = error_code


class SmsProviderUnavailable(Exception):
    """The delivery result is unknown: timeout, connection error or 5xx."""

    def __init__(self, error_class: str = "unavailable") -> None:
        super().__init__(error_class)
        self.error_class = error_class


class SmsSender(Protocol):
    def send(self, phone: str, text: str) -> SmsSendResult: ...


class MockSmsSender:
    def __init__(self) -> None:
        self.messages: list[dict[str, str]] = []

    def send(self, phone: str, text: str) -> SmsSendResult:
        self.messages.append({"phone": phone, "text": text})
        return SmsSendResult(provider_message_id=f"mock-{uuid4()}")


class HttpSmsSender:
    def __init__(self, api_url: str, api_key: str | None, sender_name: str) -> None:
        self.api_url = api_url
        self.api_key = api_key
        self.sender_name = sender_name

    def send(self, phone: str, text: str) -> SmsSendResult:
        payload = json.dumps(
            {"to": phone, "text": text, "sender": self.sender_name},
            ensure_ascii=False,
        ).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        request = urllib.request.Request(self.api_url, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=settings.sms_provider_timeout_seconds) as response:
                body = response.read().decode("utf-8") or "{}"
        except urllib.error.HTTPError as exc:
            if 400 <= exc.code < 500:
                raise SmsExplicitReject(error_code=f"http_{exc.code}") from None
            raise SmsProviderUnavailable(error_class=f"http_{exc.code}") from None
        except (urllib.error.URLError, socket.timeout, TimeoutError) as exc:
            raise SmsProviderUnavailable(error_class=type(exc).__name__) from None
        except OSError as exc:
            raise SmsProviderUnavailable(error_class=type(exc).__name__) from None

        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            raise SmsProviderUnavailable(error_class="invalid_response") from None
        message_id = None
        if isinstance(parsed, dict):
            message_id = parsed.get("message_id") or parsed.get("id")
        return SmsSendResult(provider_message_id=str(message_id) if message_id else None)


_mock_sender = MockSmsSender()


def build_sms_sender() -> SmsSender:
    provider = (settings.sms_provider or "").strip().lower()
    if provider == "mock":
        return _mock_sender
    return HttpSmsSender(
        api_url=settings.sms_provider_api_url or "",
        api_key=settings.sms_provider_api_key,
        sender_name=settings.sms_sender_name,
    )


def registration_sms_text(code: str | None, account_exists: bool, locale: str = DEFAULT_LOCALE) -> str:
    templates = REGISTRATION_TEMPLATES.get(locale, REGISTRATION_TEMPLATES[DEFAULT_LOCALE])
    if account_exists:
        return templates["exists"]
    return templates["code"].format(code=code)


def password_reset_sms_text(code: str | None, known_account: bool) -> str:
    if known_account and code:
        return PASSWORD_RESET_MESSAGE.format(code=code)
    return PASSWORD_RESET_UNKNOWN_MESSAGE


def send_otp_sms(phone: str, text: str) -> SmsSendResult:
    return build_sms_sender().send(phone, text)
