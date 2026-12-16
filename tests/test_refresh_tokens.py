import unittest
from datetime import datetime, timedelta

from app.access import utcnow
from app.models import RefreshToken
from support import AuthApiTestCase


class RefreshTokenTestCase(AuthApiTestCase):
    def login(self, username: str, password: str = "secret-pass"):
        response = self.client.post(
            "/auth/token",
            json={"username": username, "password": password},
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_login_returns_refresh_token_and_performer_claims(self):
        self.add_performer("+79991234567", person_id=1042)

        body = self.login("+79991234567")

        self.assertTrue(body["refresh_token"])
        self.assertTrue(body["refresh_expires_at"])
        access_expires = datetime.fromisoformat(body["expires_at"])
        refresh_expires = datetime.fromisoformat(body["refresh_expires_at"])
        self.assertGreater(refresh_expires, access_expires)
        self.assertLessEqual(refresh_expires - access_expires, timedelta(days=30))
        claims = self.claimed_consents(body["access_token"])
        self.assertEqual(
            claims,
            ["offer_notifications", "personal_data_processing", "self_employed_terms"],
        )
        with self.Session() as db:
            stored = db.query(RefreshToken).one()
            self.assertNotEqual(stored.token_hash, body["refresh_token"])
            self.assertEqual(len(stored.token_hash), 64)

    def test_refresh_rotates_token_and_reuse_revokes_family(self):
        self.add_performer("+79991234567")
        first = self.login("+79991234567")

        rotated = self.client.post(
            "/auth/refresh",
            json={"refresh_token": first["refresh_token"]},
        )

        self.assertEqual(rotated.status_code, 200, rotated.text)
        rotated_body = rotated.json()
        self.assertNotEqual(rotated_body["refresh_token"], first["refresh_token"])
        self.assertTrue(rotated_body["access_token"])

        reused = self.client.post(
            "/auth/refresh",
            json={"refresh_token": first["refresh_token"]},
        )
        self.assertEqual(reused.status_code, 401, reused.text)
        self.assertEqual(reused.json()["detail"]["code"], "refresh_token_reused")

        latest = self.client.post(
            "/auth/refresh",
            json={"refresh_token": rotated_body["refresh_token"]},
        )
        self.assertEqual(latest.status_code, 401, latest.text)
        self.assertEqual(latest.json()["detail"]["code"], "refresh_token_reused")

        with self.Session() as db:
            family_ids = {row.family_id for row in db.query(RefreshToken).all()}
            self.assertEqual(len(family_ids), 1)
            self.assertTrue(all(row.revoked_at is not None for row in db.query(RefreshToken).all()))

    def test_unknown_and_expired_refresh_tokens_are_invalid(self):
        unknown = self.client.post(
            "/auth/refresh",
            json={"refresh_token": "does-not-exist"},
        )
        self.assertEqual(unknown.status_code, 401, unknown.text)
        self.assertEqual(unknown.json()["detail"]["code"], "invalid_token")

        self.add_performer("+79991234567")
        body = self.login("+79991234567")
        with self.Session() as db:
            stored = db.query(RefreshToken).one()
            stored.expires_at = utcnow() - timedelta(seconds=1)
            db.commit()

        expired = self.client.post(
            "/auth/refresh",
            json={"refresh_token": body["refresh_token"]},
        )
        self.assertEqual(expired.status_code, 401, expired.text)
        self.assertEqual(expired.json()["detail"]["code"], "invalid_token")

    def test_logout_with_refresh_revokes_family_and_access_token(self):
        performer = self.add_performer("+79991234567")
        body = self.login("+79991234567")
        headers = {"Authorization": f"Bearer {body['access_token']}"}

        logout = self.client.post(
            "/auth/logout",
            json={"refresh_token": body["refresh_token"]},
            headers=headers,
        )

        self.assertEqual(logout.status_code, 204, logout.text)
        refresh = self.client.post(
            "/auth/refresh",
            json={"refresh_token": body["refresh_token"]},
        )
        self.assertEqual(refresh.status_code, 401, refresh.text)
        self.assertEqual(refresh.json()["detail"]["code"], "refresh_token_reused")
        me = self.client.get("/auth/me", headers=headers)
        self.assertEqual(me.status_code, 401, me.text)
        self.assertEqual(me.json()["detail"]["code"], "token_revoked")
        with self.Session() as db:
            row = db.query(RefreshToken).one()
            self.assertIsNotNone(row.revoked_at)

    def test_logout_without_body_revokes_all_user_refresh_tokens(self):
        self.add_performer("+79991234567")
        first = self.login("+79991234567")
        second = self.login("+79991234567")
        headers = {"Authorization": f"Bearer {first['access_token']}"}

        logout = self.client.post("/auth/logout", headers=headers)

        self.assertEqual(logout.status_code, 204, logout.text)
        for body in (first, second):
            response = self.client.post(
                "/auth/refresh",
                json={"refresh_token": body["refresh_token"]},
            )
            self.assertEqual(response.status_code, 401, response.text)

    def test_logout_requires_bearer_token(self):
        response = self.client.post("/auth/logout")
        self.assertEqual(response.status_code, 401, response.text)
        self.assertEqual(response.json()["detail"]["code"], "invalid_token")

    def test_administrator_login_also_issues_refresh_token(self):
        admin = self.add_admin()
        body = self.login("admin", "admin-pass")

        self.assertTrue(body["refresh_token"])
        with self.Session() as db:
            row = db.query(RefreshToken).one()
            self.assertEqual(row.user_id, admin.id)

    def test_service_token_does_not_issue_refresh_token(self):
        from app.models import ServiceClient
        from app.security import password_context

        with self.Session() as db:
            db.add(
                ServiceClient(
                    id=str(__import__("uuid").uuid4()),
                    client_id="OMS2",
                    secret_hash=password_context.hash("service-secret"),
                    service_name="OMS2",
                    scopes=["auth.verify"],
                    is_active=True,
                )
            )
            db.commit()

        response = self.client.post(
            "/auth/service-token",
            json={"client_id": "OMS2", "client_secret": "service-secret"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIsNone(response.json()["refresh_token"])

    def test_auth_me_returns_performer_fields(self):
        performer = self.add_performer("+79991234567", person_id=9876)
        body = self.login("+79991234567")

        response = self.client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {body['access_token']}"},
        )

        self.assertEqual(response.status_code, 200, response.text)
        payload = response.json()
        self.assertEqual(payload["user_id"], performer.id)
        self.assertEqual(payload["person_id"], "9876")
        self.assertEqual(payload["roles"], ["performer"])
        self.assertEqual(payload["display_name"], "Test User")
        self.assertEqual(payload["scopes"], ["operations"])
        self.assertIsNone(payload["organization_id"])
        self.assertTrue(payload["is_active"])

    def test_auth_me_returns_administrator_fields(self):
        admin = self.add_admin()
        body = self.login("admin", "admin-pass")

        response = self.client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {body['access_token']}"},
        )

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["user_id"], admin.id)
        self.assertEqual(response.json()["roles"], ["administrator"])

    def test_concurrent_rotation_rejects_second_request(self):
        self.add_performer("+79991234567")
        body = self.login("+79991234567")

        first = self.client.post("/auth/refresh", json={"refresh_token": body["refresh_token"]})
        second = self.client.post("/auth/refresh", json={"refresh_token": body["refresh_token"]})

        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(second.status_code, 401, second.text)
        self.assertEqual(second.json()["detail"]["code"], "refresh_token_reused")


if __name__ == "__main__":
    unittest.main()
