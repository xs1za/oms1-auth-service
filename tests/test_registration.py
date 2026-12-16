import unittest
from datetime import timedelta
from uuid import uuid4

from app import auth_flows
from app.access import utcnow
from app.models import (
    AccessRoleAssignment,
    RegistrationChallenge,
    RegistrationTicket,
    User,
    UserConsent,
    UserLoginMethod,
)
from app.people_client import (
    PeopleServiceConflict,
    PeopleServiceUnavailable,
    PersonRegistrationResult,
)
from app.settings import settings
from support import AuthApiTestCase

PERFORMER_SUMMARY = {
    "status": "pending_verification",
    "funnel_stage": "PERFORMER_DOCS_PENDING",
    "rating": 4.0,
    "missing_documents": ["passport"],
}


class RegistrationTestCase(AuthApiTestCase):
    def setUp(self):
        super().setUp()
        self.person_calls = []
        self.original_register_person = auth_flows.register_person
        self.original_create_user = auth_flows._create_registration_user

        def fake_register_person(ticket_id, **kwargs):
            self.person_calls.append((ticket_id, kwargs))
            return PersonRegistrationResult(person_id=1234, performer=PERFORMER_SUMMARY)

        auth_flows.register_person = fake_register_person

    def test_service_token_for_oms2_has_required_claims(self):
        from app import token_keys
        from app.people_client import service_token_for_oms2

        token = service_token_for_oms2()
        claims = token_keys.decode_access_token(token)

        self.assertEqual(claims["typ"], "service")
        self.assertEqual(claims["sub"], "OMS1")
        self.assertEqual(claims["aud"], "OMS2")
        self.assertEqual(claims["scopes"], ["employees:register"])
        self.assertNotEqual(claims["aud"], settings.jwt_user_audience)
        self.assertNotIn("roles", claims)
        self.assertTrue(claims["jti"])
        self.assertLessEqual(claims["exp"] - claims["iat"], 300)

    def tearDown(self):
        auth_flows.register_person = self.original_register_person
        auth_flows._create_registration_user = self.original_create_user
        super().tearDown()

    def test_full_registration_flow_creates_performer_account_and_tokens(self):
        start = self.start_registration("89991234567")

        self.assertEqual(start.status_code, 202, start.text)
        start_body = start.json()
        self.assertEqual(start_body["delivery_channel"], "sms")
        self.assertEqual(start_body["retry_after_seconds"], 60)
        self.assertTrue(start_body["challenge_id"])
        self.assertIn("000000", self._last_sms_text())

        confirm = self.confirm_registration(start_body["challenge_id"])

        self.assertEqual(confirm.status_code, 200, confirm.text)
        confirm_body = confirm.json()
        self.assertTrue(confirm_body["registration_ticket"])
        self.assertEqual(confirm_body["phone"], "+79991234567")

        complete = self.complete_registration(confirm_body["registration_ticket"])

        self.assertEqual(complete.status_code, 201, complete.text)
        body = complete.json()
        self.assertEqual(body["token_type"], "bearer")
        self.assertTrue(body["access_token"])
        self.assertTrue(body["refresh_token"])
        self.assertEqual(body["user"]["person_id"], "1234")
        self.assertEqual(body["user"]["roles"], ["performer"])
        self.assertEqual(body["user"]["display_name"], "Иван Петров")
        self.assertEqual(body["performer"], PERFORMER_SUMMARY)
        self.assertEqual(self.claimed_consents(body["access_token"]), [
            "offer_notifications",
            "personal_data_processing",
            "self_employed_terms",
        ])

        with self.Session() as db:
            user = db.query(User).filter(User.username == "+79991234567").one()
            self.assertEqual(user.person_id, 1234)
            self.assertEqual(user.login_methods[0].identifier, "+79991234567")
            self.assertIsNotNone(user.login_methods[0].verified_at)
            self.assertEqual(
                sorted(consent.consent_code for consent in db.query(UserConsent).filter_by(user_id=user.id)),
                ["offer_notifications", "personal_data_processing", "self_employed_terms"],
            )
            roles = db.query(AccessRoleAssignment).filter_by(user_id=user.id).all()
            self.assertEqual([role.role_code for role in roles], ["performer"])
            ticket = db.query(RegistrationTicket).one()
            self.assertEqual(ticket.status, "consumed")
            self.assertEqual(ticket.person_id, 1234)
            challenge = db.query(RegistrationChallenge).one()
            self.assertEqual(challenge.status, "verified")

        self.assertEqual(len(self.person_calls), 1)
        self.assertEqual(self.person_calls[0][1]["phone"], "+79991234567")
        self.assertEqual(self.person_calls[0][1]["surname"], "Петров")

        login = self.client.post(
            "/auth/token",
            json={"username": "+79991234567", "password": "S3cure-pass"},
        )
        self.assertEqual(login.status_code, 200, login.text)
        self.assertIn("refresh_token", login.json())

    def test_repeat_confirmation_returns_same_live_ticket(self):
        start = self.start_registration()
        first = self.confirm_registration(start.json()["challenge_id"])
        second = self.confirm_registration(start.json()["challenge_id"])

        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(first.json()["registration_ticket"], second.json()["registration_ticket"])
        with self.Session() as db:
            self.assertEqual(db.query(RegistrationTicket).count(), 1)

    def test_repeat_confirmation_survives_challenge_expiry_while_ticket_lives(self):
        start = self.start_registration()
        challenge_id = start.json()["challenge_id"]
        first = self.confirm_registration(challenge_id)
        self.assertEqual(first.status_code, 200, first.text)

        with self.Session() as db:
            challenge = db.query(RegistrationChallenge).one()
            challenge.expires_at = utcnow() - timedelta(seconds=1)
            db.commit()

        second = self.confirm_registration(challenge_id)

        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(second.json()["registration_ticket"], first.json()["registration_ticket"])

        with self.Session() as db:
            ticket = db.query(RegistrationTicket).one()
            ticket.expires_at = utcnow() - timedelta(seconds=1)
            db.commit()

        expired = self.confirm_registration(challenge_id)
        self.assertEqual(expired.status_code, 410, expired.text)

    def test_repeat_completion_after_consumed_is_conflict(self):
        ticket = self.issue_ticket()
        first = self.complete_registration(ticket)
        second = self.complete_registration(ticket)

        self.assertEqual(first.status_code, 201, first.text)
        self.assertEqual(second.status_code, 409, second.text)
        self.assertEqual(second.json()["detail"]["code"], "registration_already_completed")
        self.assertEqual(len(self.person_calls), 1)

    def test_validation_errors_do_not_consume_ticket(self):
        ticket = self.issue_ticket()

        weak = self.complete_registration(ticket, password="short")
        self.assertEqual(weak.status_code, 422, weak.text)
        self.assertEqual(weak.json()["detail"]["code"], "weak_password")

        payload = self.registration_payload(ticket)
        payload["consents"] = [{"code": "personal_data_processing", "version": "2026-05-01", "accepted": True}]
        missing_consent = self.client.post(
            "/auth/registration",
            json=payload,
            headers={"Idempotency-Key": str(uuid4())},
        )
        self.assertEqual(missing_consent.status_code, 422, missing_consent.text)
        self.assertEqual(missing_consent.json()["detail"]["code"], "consent_required")

        with self.Session() as db:
            self.assertEqual(db.query(RegistrationTicket).one().status, "issued")

        completed = self.complete_registration(ticket)
        self.assertEqual(completed.status_code, 201, completed.text)

    def test_person_created_ticket_resumes_without_second_person(self):
        ticket = self.issue_ticket()
        calls = {"count": 0}

        def fail_once(*args, **kwargs):
            calls["count"] += 1
            raise RuntimeError("simulated user creation failure")

        auth_flows._create_registration_user = fail_once
        first = self.complete_registration(ticket)

        self.assertEqual(first.status_code, 500)
        with self.Session() as db:
            stored = db.query(RegistrationTicket).one()
            self.assertEqual(stored.status, "person_created")
            self.assertEqual(stored.person_id, 1234)
            self.assertEqual(db.query(User).count(), 0)

        auth_flows._create_registration_user = self.original_create_user
        second = self.complete_registration(ticket)

        self.assertEqual(second.status_code, 201, second.text)
        self.assertEqual(second.json()["performer"], PERFORMER_SUMMARY)
        self.assertEqual(len(self.person_calls), 1)
        with self.Session() as db:
            self.assertEqual(db.query(User).count(), 1)
            self.assertEqual(db.query(RegistrationTicket).one().status, "consumed")

    def test_person_created_retry_does_not_depend_on_oms2(self):
        ticket = self.issue_ticket()

        def fail_once(*args, **kwargs):
            raise RuntimeError("simulated user creation failure")

        auth_flows._create_registration_user = fail_once
        first = self.complete_registration(ticket)
        self.assertEqual(first.status_code, 500)

        def unavailable(*args, **kwargs):
            raise PeopleServiceUnavailable("timeout")

        auth_flows.register_person = unavailable
        auth_flows._create_registration_user = self.original_create_user
        second = self.complete_registration(ticket)

        self.assertEqual(second.status_code, 201, second.text)
        self.assertEqual(second.json()["performer"], PERFORMER_SUMMARY)
        self.assertEqual(second.json()["user"]["person_id"], "1234")
        self.assertEqual(len(self.person_calls), 1)

    def test_occupied_phone_with_other_person_id_returns_registration_incomplete(self):
        self.add_user("+79991234567", person_id=999)
        ticket = self.issue_ticket()

        response = self.complete_registration(ticket)

        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()["detail"]["code"], "registration_incomplete")
        with self.Session() as db:
            stored = db.query(RegistrationTicket).one()
            self.assertEqual(stored.status, "person_created")
            self.assertEqual(stored.person_id, 1234)

    def test_person_id_bound_to_other_username_returns_registration_incomplete(self):
        self.add_user("someone-else", person_id=1234)
        ticket = self.issue_ticket()

        response = self.complete_registration(ticket)

        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()["detail"]["code"], "registration_incomplete")
        with self.Session() as db:
            self.assertEqual(db.query(User).filter_by(username="+79991234567").count(), 0)

    def test_people_service_unavailable_keeps_ticket_issued(self):
        ticket = self.issue_ticket()

        def unavailable(*args, **kwargs):
            raise PeopleServiceUnavailable("timeout")

        auth_flows.register_person = unavailable
        response = self.complete_registration(ticket)

        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["detail"]["code"], "people_service_unavailable")
        with self.Session() as db:
            self.assertEqual(db.query(RegistrationTicket).one().status, "issued")
        self.assertEqual(db.query(User).count(), 0)

    def test_people_service_conflict_maps_to_registration_incomplete(self):
        ticket = self.issue_ticket()

        def conflict(*args, **kwargs):
            raise PeopleServiceConflict("idempotency_key_reuse")

        auth_flows.register_person = conflict
        response = self.complete_registration(ticket)

        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(response.json()["detail"]["code"], "registration_incomplete")

    def test_unknown_and_expired_tickets_return_gone(self):
        unknown = self.complete_registration("unknown-ticket")
        self.assertEqual(unknown.status_code, 410, unknown.text)
        self.assertEqual(unknown.json()["detail"]["code"], "registration_ticket_expired")

        ticket = self.issue_ticket()
        with self.Session() as db:
            stored = db.query(RegistrationTicket).one()
            stored.expires_at = utcnow() - timedelta(seconds=1)
            db.commit()
        expired = self.complete_registration(ticket)
        self.assertEqual(expired.status_code, 410, expired.text)
        self.assertEqual(expired.json()["detail"]["code"], "registration_ticket_expired")

    def test_occupied_phone_returns_same_challenge_shape_and_never_confirms(self):
        self.add_performer("+79991234567")

        start = self.start_registration("89991234567")

        self.assertEqual(start.status_code, 202, start.text)
        self.assertEqual(
            set(start.json()),
            {"challenge_id", "expires_at", "retry_after_seconds", "delivery_channel"},
        )
        self.assertNotIn("000000", self._last_sms_text())
        with self.Session() as db:
            challenge = db.query(RegistrationChallenge).one()
            self.assertEqual(challenge.status, "account_exists")
            self.assertIsNone(challenge.code_hash)
            self.assertEqual(challenge.user_id, db.query(User).one().id)

        confirm = self.confirm_registration(start.json()["challenge_id"], "000000")
        self.assertEqual(confirm.status_code, 422, confirm.text)
        self.assertEqual(confirm.json()["detail"]["code"], "invalid_code")

    def test_wrong_code_attempts_are_limited(self):
        start = self.start_registration()
        challenge_id = start.json()["challenge_id"]

        first = self.confirm_registration(challenge_id, "111111")
        second = self.confirm_registration(challenge_id, "222222")
        third = self.confirm_registration(challenge_id, "333333")
        blocked = self.confirm_registration(challenge_id, "000000")

        self.assertEqual(first.status_code, 422, first.text)
        self.assertEqual(second.status_code, 422, second.text)
        self.assertEqual(third.status_code, 422, third.text)
        self.assertEqual(blocked.status_code, 429, blocked.text)
        self.assertEqual(blocked.json()["detail"]["code"], "too_many_attempts")
        with self.Session() as db:
            self.assertEqual(db.query(RegistrationTicket).count(), 0)

    def test_idempotency_key_is_required_and_must_be_uuid(self):
        ticket = self.issue_ticket()

        missing = self.client.post("/auth/registration", json=self.registration_payload(ticket))
        invalid = self.client.post(
            "/auth/registration",
            json=self.registration_payload(ticket),
            headers={"Idempotency-Key": "not-a-uuid"},
        )

        self.assertEqual(missing.status_code, 422, missing.text)
        self.assertEqual(missing.json()["detail"]["code"], "validation_error")
        self.assertEqual(invalid.status_code, 422, invalid.text)
        self.assertEqual(invalid.json()["detail"]["code"], "validation_error")

    def test_invalid_phone_and_cooldown(self):
        invalid = self.start_registration("123")
        self.assertEqual(invalid.status_code, 422, invalid.text)
        self.assertEqual(invalid.json()["detail"]["code"], "invalid_phone")

        foreign = self.start_registration("+447911123456")
        self.assertEqual(foreign.status_code, 422, foreign.text)
        self.assertEqual(foreign.json()["detail"]["code"], "invalid_phone")

        start = self.start_registration()
        self.assertEqual(start.status_code, 202, start.text)
        retry = self.start_registration("+7 (999) 123-45-67")
        self.assertEqual(retry.status_code, 429, retry.text)
        self.assertEqual(retry.json()["detail"]["code"], "retry_too_soon")
        self.assertIn("Retry-After", retry.headers)
        self.assertEqual(len(self.person_calls), 0)

    def test_locale_is_validated_and_used_for_sms_template(self):
        unsupported = self.client.post(
            "/auth/registration/phone-verifications",
            json={"phone": "+79991234567", "locale": "en-US"},
        )
        self.assertEqual(unsupported.status_code, 422, unsupported.text)
        self.assertEqual(unsupported.json()["detail"]["code"], "validation_error")

        normalized = self.client.post(
            "/auth/registration/phone-verifications",
            json={"phone": "+79991234567", "locale": "ru-ru"},
        )
        self.assertEqual(normalized.status_code, 202, normalized.text)
        self.assertTrue(self._last_sms_text().startswith("Код подтверждения регистрации:"))

    def test_admin_can_assign_performer_role_without_context(self):
        admin = self.add_admin()
        performer = self.add_user("candidate", person_id=2001)

        response = self.client.post(
            f"/admin/users/{performer.id}/role-assignments",
            json={
                "role_code": "performer",
                "valid_from": utcnow().isoformat(),
                "reason": "Performer onboarding",
            },
            headers=self.auth_headers(admin),
        )

        self.assertEqual(response.status_code, 201, response.text)
        self.assertEqual(response.json()["role_code"], "performer")
        with self.Session() as db:
            roles = db.query(AccessRoleAssignment).filter_by(user_id=performer.id).all()
            self.assertEqual([role.role_code for role in roles], ["performer"])

    def _last_sms_text(self) -> str:
        messages = self._sms_messages()
        return messages[-1]["text"] if messages else ""

    def _sms_messages(self):
        from app import sms

        return sms._mock_sender.messages


if __name__ == "__main__":
    unittest.main()
