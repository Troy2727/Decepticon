"""Password strength scoring via zxcvbn.

A single agent-facing tool, :func:`score_password_strength`, for judging
how weak a credential found during an engagement actually is (default
creds, a password reused from a phishing haul, a guessable rotation
policy pattern) without needing a cracking run. zxcvbn is a pure-Python
library — no sandbox binary involved — so this tool runs directly in the
langgraph container.
"""

from __future__ import annotations

import json
from typing import Any

from langchain_core.tools import tool

_STRENGTH_LABELS = {
    0: "very weak",
    1: "weak",
    2: "fair",
    3: "strong",
    4: "very strong",
}


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


@tool
def score_password_strength(password: str, user_inputs: list[str] | None = None) -> str:
    """Score a password's real-world crack resistance with zxcvbn.

    ``user_inputs`` should carry context specific to the account — names,
    company/site names, dates — so zxcvbn penalizes passwords built from
    them (``score`` drops even when the string looks complex). Returns a
    JSON object with the 0-4 ``score`` (0 = very weak, 4 = very strong), a
    ``label``, zxcvbn's estimated ``crack_time_display`` for an offline
    fast-hash attack, and the pattern ``warning``/``suggestions`` zxcvbn
    found, if any.
    """
    try:
        import zxcvbn  # noqa: PLC0415
    except ImportError:
        return _json({"error": "zxcvbn not installed in the langgraph container"})

    result = zxcvbn.zxcvbn(password, user_inputs=user_inputs or [])
    feedback = result.get("feedback", {})
    score = result.get("score", 0)
    crack_times = result.get("crack_times_display", {})
    return _json(
        {
            "score": score,
            "label": _STRENGTH_LABELS.get(score, "unknown"),
            "crack_time_display": crack_times.get("offline_fast_hashing_1e10_per_second"),
            "warning": feedback.get("warning") or None,
            "suggestions": feedback.get("suggestions") or [],
        }
    )


PASSWORD_STRENGTH_TOOLS = [score_password_strength]
