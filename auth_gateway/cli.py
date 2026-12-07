"""Runnable CLI example for JWTManager, RBAC, and TokenBucketRateLimiter."""

from __future__ import annotations

from .security import JWTManager, TokenBucketRateLimiter, authorize_role


def main() -> None:
    jwt = JWTManager(secret="super-secret-key", ttl_seconds=600)
    token = jwt.issue(subject="satej", role="admin")
    claims = jwt.verify(token)
    print("Verified claims:", claims)
    print("Admin authorized:", authorize_role(claims, ["admin"]))

    limiter = TokenBucketRateLimiter(capacity=2, refill_per_sec=0.5)
    print("Rate limit checks:", [limiter.allow("satej") for _ in range(3)])


if __name__ == "__main__":
    main()
