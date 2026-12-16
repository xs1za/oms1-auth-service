import unittest
from pathlib import Path

import yaml

SPEC_PATH = Path(__file__).resolve().parents[1] / "api" / "openapi.yaml"

PUBLIC_OPERATIONS = {
    ("post", "/v1/auth/token"): "oms1UserToken",
    ("post", "/v1/auth/registration/phone-verifications"): "oms1StartRegistrationPhoneVerification",
    (
        "post",
        "/v1/auth/registration/phone-verifications/{challengeId}/confirm",
    ): "oms1ConfirmRegistrationPhoneVerification",
    ("post", "/v1/auth/registration"): "oms1CompleteRegistration",
    ("post", "/v1/auth/refresh"): "oms1RefreshSession",
    ("post", "/v1/auth/logout"): "oms1Logout",
    ("get", "/v1/auth/me"): "oms1GetCurrentUser",
    ("post", "/v1/auth/password-reset/requests"): "oms1StartPasswordReset",
    ("post", "/v1/auth/password-reset/confirm"): "oms1ConfirmPasswordReset",
}
PUBLIC_PATHS = {path for _, path in PUBLIC_OPERATIONS}
BEARER_PUBLIC_PATHS = {"/v1/auth/logout", "/v1/auth/me"}
IDENTITY_OPERATIONS = {
    ("post", "/v1/users/{userId}/role-assignments"): "oms1CreateRoleAssignment",
    ("post", "/v1/role-assignments/{assignmentId}/revoke"): "oms1RevokeRoleAssignment",
    ("post", "/v1/users/{userId}/operator-employment-periods"): "oms1CreateOperatorEmploymentPeriod",
    ("post", "/v1/operator-employment-periods/{periodId}/terminate"): "oms1TerminateOperatorEmploymentPeriod",
    ("post", "/v1/users/{userId}/external-memberships"): "oms1CreateExternalMembership",
    ("post", "/v1/external-memberships/{membershipId}/revoke"): "oms1RevokeExternalMembership",
    ("put", "/v1/users/{userId}/performer-link"): "oms1SetPerformerLink",
}


def iter_operations(spec: dict):
    for path, path_item in spec.get("paths", {}).items():
        for method, operation in path_item.items():
            if method in {"get", "post", "put", "patch", "delete", "head", "options", "trace"}:
                yield method, path, operation


def iter_refs(value):
    if isinstance(value, dict):
        if isinstance(value.get("$ref"), str):
            yield value["$ref"]
        for child in value.values():
            yield from iter_refs(child)
    elif isinstance(value, list):
        for child in value:
            yield from iter_refs(child)


def resolve_pointer(spec: dict, ref: str):
    if not ref.startswith("#/"):
        raise KeyError(ref)
    current = spec
    for part in ref[2:].split("/"):
        current = current[part.replace("~1", "/").replace("~0", "~")]
    return current


class OpenApiFragmentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with SPEC_PATH.open(encoding="utf-8") as stream:
            cls.spec = yaml.safe_load(stream)
        cls.operations = list(iter_operations(cls.spec))

    def test_fragment_is_openapi_31_yaml_without_backend_server(self):
        self.assertEqual(self.spec["openapi"], "3.1.0")
        self.assertNotIn("servers", self.spec)
        self.assertEqual(self.spec["info"]["x-oms-owner"], "OMS1")
        self.assertEqual(self.spec["x-oms-owner"], "OMS1")

    def test_public_auth_operations_are_exposed_on_public_plane(self):
        for key, expected_id in PUBLIC_OPERATIONS.items():
            method, path = key
            operation = self.spec["paths"][path][method]
            self.assertEqual(operation["operationId"], expected_id)
            self.assertEqual(operation["x-oms-owner"], "OMS1")
            self.assertEqual(operation["x-oms-plane"], "public")
            self.assertEqual(operation["x-oms-api-family"], "auth")
            if path in BEARER_PUBLIC_PATHS:
                self.assertEqual(operation["security"], [{"bearerAuth": []}])
            else:
                self.assertEqual(operation.get("security", []), [])
            self.assertNotIn("x-required-roles", operation)

    def test_identity_operations_are_operator_plane_and_require_administrator(self):
        for key, expected_id in IDENTITY_OPERATIONS.items():
            method, path = key
            operation = self.spec["paths"][path][method]
            self.assertEqual(operation["operationId"], expected_id)
            self.assertEqual(operation["x-oms-owner"], "OMS1")
            self.assertEqual(operation["x-oms-plane"], "ops")
            self.assertEqual(operation["x-oms-api-family"], "identity")
            self.assertEqual(operation["security"], [{"bearerAuth": []}])
            self.assertIn("administrator", operation["x-required-roles"])

    def test_internal_backend_paths_are_not_published(self):
        paths = set(self.spec["paths"])
        self.assertEqual(paths, {*PUBLIC_PATHS, *(path for _, path in IDENTITY_OPERATIONS)})
        for path in paths:
            self.assertNotIn("/admin", path)
            self.assertNotIn("/oms1", path)
            self.assertNotIn("/auth/verify", path)
            self.assertNotIn("/auth/service-token", path)

    def test_operation_ids_are_unique_and_owned_by_oms1(self):
        operation_ids = [operation["operationId"] for _, _, operation in self.operations]
        self.assertEqual(len(operation_ids), len(set(operation_ids)))
        for operation_id in operation_ids:
            self.assertTrue(operation_id.startswith("oms1"), operation_id)

    def test_all_refs_are_local_and_resolve(self):
        for ref in iter_refs(self.spec):
            self.assertTrue(ref.startswith("#/"), ref)
            self.assertIsNotNone(resolve_pointer(self.spec, ref))

    def test_bearer_security_scheme_is_declared(self):
        scheme = self.spec["components"]["securitySchemes"]["bearerAuth"]
        self.assertEqual(scheme["type"], "http")
        self.assertEqual(scheme["scheme"], "bearer")
        self.assertEqual(scheme["bearerFormat"], "JWT")


if __name__ == "__main__":
    unittest.main()
