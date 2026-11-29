import pytest

from app.core.redaction import REDACTED, redact


@pytest.mark.parametrize(
    ("raw", "leaked"),
    [
        ("Authorization: Bearer abc.def-ghi_123", "abc.def-ghi_123"),
        ("token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl here", "c2lnbmF0dXJl"),
        ("connecting to postgresql://app:hunter2@db:5432/x", "hunter2"),
        ("password=hunter2 user=bob", "hunter2"),
        ('{"client_secret": "s3cr3t-value"}', "s3cr3t-value"),
        ("api_key: AKIA1234567890", "AKIA1234567890"),
    ],
)
def test_inline_secrets_are_redacted(raw: str, leaked: str) -> None:
    out = redact(raw)
    assert leaked not in out
    assert REDACTED in out


def test_secret_keys_redacted_recursively() -> None:
    data = {
        "user": "alice@example.com",
        "client_secret": "abc",
        "nested": {"refresh_token": "def", "items": [{"Password": "ghi"}, "ok"]},
        "tuple": ("Bearer xyz123",),
    }
    out = redact(data)
    assert out["user"] == "alice@example.com"
    assert out["client_secret"] == REDACTED
    assert out["nested"]["refresh_token"] == REDACTED
    assert out["nested"]["items"][0]["Password"] == REDACTED
    assert out["nested"]["items"][1] == "ok"
    assert out["tuple"] == ("Bearer " + REDACTED,)
    # The input is not mutated.
    assert data["client_secret"] == "abc"


@pytest.mark.parametrize(
    "payload",
    [
        "x" * 200_000,
        "a" * 200_000 + "://",
        "password" * 25_000,
        "secret_" * 30_000 + "=",
        "http://" + "u" * 200_000,
    ],
)
def test_redaction_is_linear_on_adversarial_input(payload: str) -> None:
    # Log content is attacker-controlled; catastrophic backtracking would be a DoS.
    import time

    start = time.perf_counter()
    redact(payload)
    assert time.perf_counter() - start < 1.0


def test_harmless_text_unchanged() -> None:
    text = "User alice signed in from 203.0.113.7 using Outlook"
    assert redact(text) == text
    assert redact(42) == 42
    assert redact(None) is None
