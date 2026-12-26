"""Tests for decepticon.tools.research.password_strength."""

from __future__ import annotations

import json

from decepticon.tools.research.password_strength import score_password_strength


class TestScorePasswordStrength:
    def test_weak_common_password_scores_low(self) -> None:
        result = json.loads(score_password_strength.invoke({"password": "password123"}))
        assert result["score"] <= 1
        assert result["label"] in ("very weak", "weak")

    def test_strong_random_password_scores_high(self) -> None:
        result = json.loads(score_password_strength.invoke({"password": "xK9#mQ2$vL7!wP4@tR8&"}))
        assert result["score"] >= 3
        assert result["label"] in ("strong", "very strong")

    def test_user_inputs_penalize_contextual_password(self) -> None:
        without_context = json.loads(score_password_strength.invoke({"password": "AcmeCorp2026!"}))
        with_context = json.loads(
            score_password_strength.invoke(
                {"password": "AcmeCorp2026!", "user_inputs": ["AcmeCorp", "2026"]}
            )
        )
        assert with_context["score"] <= without_context["score"]

    def test_returns_crack_time_display(self) -> None:
        result = json.loads(score_password_strength.invoke({"password": "hunter2"}))
        assert "crack_time_display" in result

    def test_response_is_valid_json_with_expected_keys(self) -> None:
        raw = score_password_strength.invoke({"password": "test"})
        parsed = json.loads(raw)
        assert {"score", "label", "crack_time_display", "warning", "suggestions"} <= set(
            parsed.keys()
        )
