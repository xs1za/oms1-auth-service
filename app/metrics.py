"""Prometheus metrics owned by OMS1."""

from prometheus_client import CollectorRegistry, Counter

METRICS_REGISTRY = CollectorRegistry()

OTP_SMS_RESERVED = Counter(
    "oms1_otp_sms_reserved_total",
    "OTP SMS slots reserved before the provider call.",
    ["purpose"],
    registry=METRICS_REGISTRY,
)
OTP_SMS_SENT = Counter(
    "oms1_otp_sms_sent_total",
    "OTP SMS messages accepted by the provider.",
    ["purpose"],
    registry=METRICS_REGISTRY,
)
OTP_SMS_LIMITED = Counter(
    "oms1_otp_sms_limited_total",
    "OTP SMS requests rejected by a delivery limit.",
    ["reason"],
    registry=METRICS_REGISTRY,
)
OTP_SMS_PROVIDER_ERRORS = Counter(
    "oms1_otp_sms_provider_errors_total",
    "OTP SMS provider failures by error class.",
    ["error_class"],
    registry=METRICS_REGISTRY,
)
REGISTRATION = Counter(
    "oms1_registration_total",
    "Performer registration results.",
    ["result"],
    registry=METRICS_REGISTRY,
)
REFRESH_REUSE = Counter(
    "oms1_refresh_reuse_detected_total",
    "Reuse of an already revoked refresh token.",
    registry=METRICS_REGISTRY,
)


def record_reserved(purpose: str) -> None:
    OTP_SMS_RESERVED.labels(purpose=purpose).inc()


def record_sent(purpose: str) -> None:
    OTP_SMS_SENT.labels(purpose=purpose).inc()


def record_limited(reason: str) -> None:
    OTP_SMS_LIMITED.labels(reason=reason).inc()


def record_provider_error(error_class: str) -> None:
    OTP_SMS_PROVIDER_ERRORS.labels(error_class=error_class).inc()


def record_registration(result: str) -> None:
    REGISTRATION.labels(result=result).inc()
