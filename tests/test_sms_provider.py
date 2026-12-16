import unittest
import urllib.error
from unittest.mock import patch

from app.settings import settings
from app.sms import HttpSmsSender, SmsExplicitReject, SmsProviderUnavailable


class FakeResponse:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def read(self) -> bytes:
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class SmsProviderAdapterTestCase(unittest.TestCase):
    def sender(self) -> HttpSmsSender:
        return HttpSmsSender("https://sms.example/api", "secret-key", "OMS")

    def test_success_response_returns_message_id(self):
        with patch("app.sms.urllib.request.urlopen", return_value=FakeResponse(b'{"message_id": "m-1"}')):
            result = self.sender().send("+79991234567", "text")
        self.assertEqual(result.provider_message_id, "m-1")

    def test_client_error_is_explicit_reject(self):
        error = urllib.error.HTTPError("https://sms.example/api", 400, "bad", {}, None)
        with patch("app.sms.urllib.request.urlopen", side_effect=error):
            with self.assertRaises(SmsExplicitReject) as raised:
                self.sender().send("+79991234567", "text")
        self.assertEqual(raised.exception.error_code, "http_400")

    def test_server_error_is_unavailable(self):
        error = urllib.error.HTTPError("https://sms.example/api", 503, "unavailable", {}, None)
        with patch("app.sms.urllib.request.urlopen", side_effect=error):
            with self.assertRaises(SmsProviderUnavailable) as raised:
                self.sender().send("+79991234567", "text")
        self.assertEqual(raised.exception.error_class, "http_503")

    def test_timeout_is_unavailable(self):
        with patch("app.sms.urllib.request.urlopen", side_effect=TimeoutError("timed out")):
            with self.assertRaises(SmsProviderUnavailable) as raised:
                self.sender().send("+79991234567", "text")
        self.assertEqual(raised.exception.error_class, "TimeoutError")

    def test_invalid_json_is_unavailable(self):
        with patch("app.sms.urllib.request.urlopen", return_value=FakeResponse(b"not-json")):
            with self.assertRaises(SmsProviderUnavailable) as raised:
                self.sender().send("+79991234567", "text")
        self.assertEqual(raised.exception.error_class, "invalid_response")


class RuntimeValidationTestCase(unittest.TestCase):
    def test_production_rejects_mock_sms_provider(self):
        with (
            patch.object(settings, "app_env", "production"),
            patch.object(settings, "sms_provider", "mock"),
        ):
            with self.assertRaises(RuntimeError):
                settings.validate_runtime()

    def test_production_requires_global_daily_limit(self):
        with (
            patch.object(settings, "app_env", "production"),
            patch.object(settings, "sms_provider", "http"),
            patch.object(settings, "sms_provider_api_url", "https://sms.example/api"),
            patch.object(settings, "sms_provider_api_key", "key"),
            patch.object(settings, "otp_sms_global_daily_limit", None),
            patch.object(settings, "otp_sms_hmac_key", "a"),
            patch.object(settings, "otp_code_hmac_key", "b"),
            patch.object(settings, "otp_phone_encryption_key", "c"),
        ):
            with self.assertRaises(RuntimeError):
                settings.validate_runtime()

    def test_production_requires_http_provider_api_key(self):
        with (
            patch.object(settings, "app_env", "production"),
            patch.object(settings, "sms_provider", "http"),
            patch.object(settings, "sms_provider_api_url", "https://sms.example/api"),
            patch.object(settings, "sms_provider_api_key", None),
            patch.object(settings, "otp_sms_global_daily_limit", 1000),
            patch.object(settings, "otp_sms_hmac_key", "a"),
            patch.object(settings, "otp_code_hmac_key", "b"),
            patch.object(settings, "otp_phone_encryption_key", "c"),
        ):
            with self.assertRaises(RuntimeError):
                settings.validate_runtime()

    def test_production_requires_otp_secrets(self):
        with (
            patch.object(settings, "app_env", "production"),
            patch.object(settings, "sms_provider", "http"),
            patch.object(settings, "sms_provider_api_url", "https://sms.example/api"),
            patch.object(settings, "sms_provider_api_key", "key"),
            patch.object(settings, "otp_sms_global_daily_limit", 1000),
            patch.object(settings, "otp_sms_hmac_key", "a"),
            patch.object(settings, "otp_code_hmac_key", "b"),
            patch.object(settings, "otp_phone_encryption_key", ""),
        ):
            with self.assertRaises(RuntimeError):
                settings.validate_runtime()

    def test_production_accepts_fully_configured_http_provider(self):
        with (
            patch.object(settings, "app_env", "production"),
            patch.object(settings, "sms_provider", "http"),
            patch.object(settings, "sms_provider_api_url", "https://sms.example/api"),
            patch.object(settings, "sms_provider_api_key", "key"),
            patch.object(settings, "otp_sms_global_daily_limit", 1000),
            patch.object(settings, "otp_sms_hmac_key", "a"),
            patch.object(settings, "otp_code_hmac_key", "b"),
            patch.object(settings, "otp_phone_encryption_key", "c"),
        ):
            settings.validate_runtime()

    def test_dev_defaults_are_allowed(self):
        settings.validate_runtime()


if __name__ == "__main__":
    unittest.main()
