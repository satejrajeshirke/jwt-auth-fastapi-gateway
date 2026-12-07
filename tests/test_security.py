import unittest

from auth_gateway import JWTManager, TokenBucketRateLimiter, authorize_role


class TestAuthGateway(unittest.TestCase):
    def test_jwt_issue_and_verify(self):
        jwt = JWTManager(secret="test-secret", ttl_seconds=60)
        token = jwt.issue(subject="user-1", role="editor")
        claims = jwt.verify(token)
        self.assertEqual(claims["sub"], "user-1")
        self.assertTrue(authorize_role(claims, ["editor", "admin"]))
        self.assertFalse(authorize_role(claims, ["admin"]))

    def test_tampered_jwt_rejected(self):
        jwt = JWTManager(secret="test-secret", ttl_seconds=60)
        token = jwt.issue(subject="user-1", role="user")
        bad = token[:-1] + ("A" if token[-1] != "A" else "B")
        with self.assertRaises(ValueError):
            jwt.verify(bad)

    def test_rate_limiter_blocks_after_capacity(self):
        limiter = TokenBucketRateLimiter(capacity=2, refill_per_sec=0.0)
        self.assertTrue(limiter.allow("client-1"))
        self.assertTrue(limiter.allow("client-1"))
        self.assertFalse(limiter.allow("client-1"))


if __name__ == "__main__":
    unittest.main()
