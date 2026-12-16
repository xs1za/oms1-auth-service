from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    service_name: str = "OMS1"
    app_env: str = "dev"
    root_path: str = ""
    jwt_issuer: str = "urn:it-spectr:oms1"
    jwt_user_audience: str = "oms-api"
    jwt_private_key: str | None = None
    jwt_private_key_path: str | None = None
    jwt_previous_public_keys: str | None = None
    jwt_key_id: str | None = None
    access_token_expire_minutes: int = 60
    kafka_bootstrap_servers: str = "kafka.oms.svc.cluster.local:9092"
    database_url: str = "postgresql+psycopg://oms1@oms1-postgres.oms.svc.cluster.local:5432/oms1"
    admin_initial_password: str | None = None
    oms2_service_secret: str | None = None
    oms3_service_secret: str | None = None
    oms4_service_secret: str | None = None
    oms5_service_secret: str | None = None
    oms2_base_url: str = "http://oms2.oms.svc.cluster.local"
    oms2_request_timeout_seconds: float = 10.0
    oms2_service_token_ttl_seconds: int = 300
    sms_provider: str = "mock"
    sms_provider_api_url: str | None = None
    sms_provider_api_key: str | None = None
    sms_sender_name: str = "OMS"
    sms_provider_timeout_seconds: float = 5.0
    otp_sms_hmac_key: str | None = None
    otp_code_hmac_key: str | None = None
    otp_phone_encryption_key: str | None = None
    otp_sms_global_daily_limit: int | None = None
    otp_challenge_ttl_seconds: int = 300
    otp_reset_ttl_seconds: int = 900
    otp_resend_cooldown_seconds: int = 60
    otp_max_attempts: int = 3
    registration_ticket_ttl_seconds: int = 900
    refresh_token_ttl_days: int = 30

    @property
    def production(self) -> bool:
        return self.app_env.strip().lower() == "production"

    @property
    def effective_otp_sms_global_daily_limit(self) -> int:
        if self.otp_sms_global_daily_limit is not None:
            return int(self.otp_sms_global_daily_limit)
        return 0 if self.production else 1000

    def validate_runtime(self) -> None:
        provider = (self.sms_provider or "").strip().lower()
        if provider not in {"mock", "http"}:
            raise RuntimeError("SMS_PROVIDER must be mock or http")
        if provider == "http" and not (self.sms_provider_api_url or "").strip():
            raise RuntimeError("SMS_PROVIDER_API_URL is required for the http SMS provider")
        if not self.production:
            return
        if provider == "mock":
            raise RuntimeError("SMS_PROVIDER=mock is not allowed in production")
        if self.otp_sms_global_daily_limit is None:
            raise RuntimeError("OTP_SMS_GLOBAL_DAILY_LIMIT is required in production")
        if provider == "http" and not (self.sms_provider_api_key or "").strip():
            raise RuntimeError("SMS_PROVIDER_API_KEY is required for the http SMS provider in production")
        for name in ("otp_sms_hmac_key", "otp_code_hmac_key", "otp_phone_encryption_key"):
            if not (getattr(self, name) or "").strip():
                raise RuntimeError(f"{name.upper()} is required in production")


settings = Settings()
