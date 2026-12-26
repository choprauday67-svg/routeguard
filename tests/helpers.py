"""Small builders shared by the tests."""

from typing import Any

from routeguard.policy import Policy


def make_policy(rules: dict[str, Any], **extra: Any) -> Policy:
    return Policy.model_validate(
        {
            "app": "shop.main:app",
            "hooks": "hooks.py",
            "auth_probe": "GET /me",
            "users": {
                "admin": {"role": "admin"},
                "clerk": {"role": "clerk"},
                "buyer_a": {"role": "buyer"},
                "buyer_b": {"role": "buyer"},
            },
            "rules": rules,
            "database": {"url_env": "ROUTEGUARD_DB_URL", "app_env": ["DATABASE_URL"]},
        }
        | extra
    )
