import unittest

from app.healthcheck.router import router


class HealthRoutesTest(unittest.TestCase):
    def test_both_health_url_variants_are_registered(self):
        paths = {route.path for route in router.routes}
        for path in (
            "/health",
            "/health/",
            "/health/live",
            "/health/live/",
            "/health/ready",
            "/health/ready/",
        ):
            self.assertIn(path, paths)


if __name__ == "__main__":
    unittest.main()
