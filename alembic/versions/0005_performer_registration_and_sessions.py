"""performer registration, sessions, consents and OTP SMS deliveries

Revision ID: 0005_performer_registration
Revises: 0004_bigint_person_ids
Create Date: 2026-12-16
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_performer_registration"
down_revision: str | None = "0004_bigint_person_ids"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "registration_challenges",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("phone_hash", sa.String(length=64), nullable=False),
        sa.Column("phone_encrypted", sa.Text(), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=True),
        sa.Column("code_hash", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resend_available_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "purpose IN ('registration', 'password_reset')",
            name="ck_registration_challenge_purpose",
        ),
        sa.CheckConstraint(
            "status IN ('issued', 'verified', 'consumed', 'expired', 'account_exists')",
            name="ck_registration_challenge_status",
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name="fk_registration_challenge_user"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_registration_challenge_phone_purpose",
        "registration_challenges",
        ["phone_hash", "purpose", "created_at"],
    )
    op.create_index(
        "ix_registration_challenge_status_expires",
        "registration_challenges",
        ["status", "expires_at"],
    )
    op.create_index("ix_registration_challenges_user_id", "registration_challenges", ["user_id"])

    op.create_table(
        "registration_tickets",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("challenge_id", sa.String(length=36), nullable=False),
        sa.Column("ticket_hash", sa.String(length=64), nullable=False),
        sa.Column("phone_hash", sa.String(length=64), nullable=False),
        sa.Column("phone_encrypted", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("person_id", sa.BigInteger(), nullable=True),
        sa.Column("performer_summary", sa.JSON(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('issued', 'person_created', 'consumed')",
            name="ck_registration_ticket_status",
        ),
        sa.ForeignKeyConstraint(
            ["challenge_id"],
            ["registration_challenges.id"],
            name="fk_registration_ticket_challenge",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("ticket_hash", name="uq_registration_tickets_ticket_hash"),
    )
    op.create_index(
        "ix_registration_tickets_challenge_id",
        "registration_tickets",
        ["challenge_id"],
    )

    op.create_table(
        "user_consents",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("consent_code", sa.String(length=64), nullable=False),
        sa.Column("version", sa.String(length=32), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("accepted_by_user_id", sa.String(length=36), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name="fk_user_consent_user"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "user_id",
            "consent_code",
            "version",
            name="uq_user_consent_user_code_version",
        ),
    )
    op.create_index("ix_user_consents_user_id", "user_consents", ["user_id"])

    op.create_table(
        "refresh_tokens",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("family_id", sa.String(length=36), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("replaced_by_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name="fk_refresh_token_user"),
        sa.ForeignKeyConstraint(
            ["replaced_by_id"],
            ["refresh_tokens.id"],
            name="fk_refresh_token_replaced_by",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash", name="uq_refresh_tokens_token_hash"),
    )
    op.create_index("ix_refresh_tokens_user_id", "refresh_tokens", ["user_id"])
    op.create_index("ix_refresh_tokens_family_id", "refresh_tokens", ["family_id"])

    op.create_table(
        "otp_sms_deliveries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("phone_hash", sa.String(length=64), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("reserved_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("provider_message_id", sa.String(length=255), nullable=True),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.CheckConstraint(
            "status IN ('pending', 'sent', 'failed')",
            name="ck_otp_sms_delivery_status",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_otp_sms_delivery_phone_reserved",
        "otp_sms_deliveries",
        ["phone_hash", "reserved_at"],
    )
    op.create_index("ix_otp_sms_delivery_reserved_at", "otp_sms_deliveries", ["reserved_at"])


def downgrade() -> None:
    op.drop_index("ix_otp_sms_delivery_reserved_at", table_name="otp_sms_deliveries")
    op.drop_index("ix_otp_sms_delivery_phone_reserved", table_name="otp_sms_deliveries")
    op.drop_table("otp_sms_deliveries")

    op.drop_index("ix_refresh_tokens_family_id", table_name="refresh_tokens")
    op.drop_index("ix_refresh_tokens_user_id", table_name="refresh_tokens")
    op.drop_table("refresh_tokens")

    op.drop_index("ix_user_consents_user_id", table_name="user_consents")
    op.drop_table("user_consents")

    op.drop_index("ix_registration_tickets_challenge_id", table_name="registration_tickets")
    op.drop_table("registration_tickets")

    op.drop_index("ix_registration_challenges_user_id", table_name="registration_challenges")
    op.drop_index("ix_registration_challenge_status_expires", table_name="registration_challenges")
    op.drop_index("ix_registration_challenge_phone_purpose", table_name="registration_challenges")
    op.drop_table("registration_challenges")
