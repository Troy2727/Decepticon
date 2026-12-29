"""Rate-limit errors carry the provider's retry-after value."""

from __future__ import annotations

import importlib
from pathlib import Path

import httpx
import litellm
import pytest

_CONFIG_DIR = Path(__file__).resolve().parents[5] / "config"


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        ({"retry-after": "12"}, "12"),
        ({"retry-after-ms": "1500"}, "1.5"),
        ({"retry-after-ms": "soon", "retry-after": "7"}, "7"),
        ({"retry-after": "soon"}, "30"),
        ({}, None),
    ],
)
def test_rate_limit_error_keeps_retry_after(
    monkeypatch: pytest.MonkeyPatch, headers: dict[str, str], expected: str | None
) -> None:
    monkeypatch.syspath_prepend(str(_CONFIG_DIR))
    claude_code_handler = importlib.import_module("claude_code_handler")
    monkeypatch.setattr(
        claude_code_handler,
        "with_retry_on_401",
        lambda _send: httpx.Response(429, headers=headers, text="slow down"),
    )
    handler = claude_code_handler.ClaudeCodeCustomHandler()

    with pytest.raises(litellm.RateLimitError) as excinfo:
        handler.completion(
            model="auth/claude-sonnet-5-6", messages=[{"role": "user", "content": "hi"}]
        )

    assert excinfo.value.response.headers.get("retry-after") == expected
