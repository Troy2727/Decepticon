"""Tests for decepticon.tools.defense.wazuh — Sigma→Wazuh-rule converter + push."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from decepticon.tools.defense.wazuh import (
    _LOCAL_RULE_BASE,
    _LOCAL_RULE_SPAN,
    SigmaToWazuhError,
    push_custom_rule,
    sigma_to_wazuh_rule,
)

from ._run_workspace import bind_run_workspace


def _conops_with(tmp_path: Path, blue_team: dict[str, Any]) -> Path:
    (tmp_path / "conops.json").write_text(
        json.dumps({"engagement_name": "test-eng", "blue_team": blue_team}),
        encoding="utf-8",
    )
    return tmp_path


def _mock_response(status_code: int = 200, text: str = "{}") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    return resp


# ──────────────────────────────────────────────────────────────────────────────
# sigma_to_wazuh_rule
# ──────────────────────────────────────────────────────────────────────────────


class TestSigmaToWazuhRule:
    def test_single_selection_and_fields(self) -> None:
        rule = {
            "detection": {
                "selection": {"EventID": 4625, "LogonType": 3},
                "condition": "selection",
            }
        }
        xml = sigma_to_wazuh_rule(rule, "rule-1", description="Failed logon", severity="high")
        rule_int_id = int(xml.split('id="')[1].split('"')[0])
        assert _LOCAL_RULE_BASE <= rule_int_id < _LOCAL_RULE_BASE + _LOCAL_RULE_SPAN
        assert 'name="EventID"' in xml
        assert 'name="LogonType"' in xml
        assert "<description>Failed logon</description>" in xml
        assert 'level="12"' in xml  # high
        assert "<group>decepticon,</group>" in xml

    def test_deterministic_rule_id_for_same_rule_id_string(self) -> None:
        rule = {"detection": {"selection": {"field": "x"}, "condition": "selection"}}
        xml1 = sigma_to_wazuh_rule(rule, "stable-id")
        xml2 = sigma_to_wazuh_rule(rule, "stable-id")
        assert xml1 == xml2

    def test_or_condition_produces_sibling_rules(self) -> None:
        rule = {
            "detection": {
                "sel1": {"EventID": 1},
                "sel2": {"EventID": 2},
                "condition": "sel1 or sel2",
            }
        }
        xml = sigma_to_wazuh_rule(rule, "rule-or")
        assert xml.count("<rule id=") == 2

    def test_and_condition_merges_into_one_rule(self) -> None:
        rule = {
            "detection": {
                "sel1": {"EventID": 1},
                "sel2": {"User": "admin"},
                "condition": "sel1 and sel2",
            }
        }
        xml = sigma_to_wazuh_rule(rule, "rule-and")
        assert xml.count("<rule id=") == 1
        assert 'name="EventID"' in xml
        assert 'name="User"' in xml

    def test_not_negates_field(self) -> None:
        rule = {
            "detection": {
                "sel1": {"EventID": 1},
                "sel2": {"User": "admin"},
                "condition": "sel1 and not sel2",
            }
        }
        xml = sigma_to_wazuh_rule(rule, "rule-not")
        assert 'negate="yes"' in xml

    def test_contains_modifier_has_no_anchors(self) -> None:
        rule = {
            "detection": {
                "selection": {"CommandLine|contains": "mimikatz"},
                "condition": "selection",
            }
        }
        xml = sigma_to_wazuh_rule(rule, "rule-c")
        assert ">mimikatz<" in xml

    def test_startswith_endswith_anchors(self) -> None:
        rule = {
            "detection": {
                "selection": {"Image|startswith": "C:\\Temp", "Image|endswith": ".exe"},
                "condition": "selection",
            }
        }
        xml = sigma_to_wazuh_rule(rule, "rule-se")
        assert "^C:\\Temp<" in xml
        assert ".exe$<" in xml

    def test_list_value_becomes_regex_alternation(self) -> None:
        rule = {"detection": {"selection": {"EventID": [1, 2, 3]}, "condition": "selection"}}
        xml = sigma_to_wazuh_rule(rule, "rule-list")
        assert "1|2|3" in xml

    def test_missing_detection_block_raises(self) -> None:
        with pytest.raises(SigmaToWazuhError, match="detection"):
            sigma_to_wazuh_rule({}, "rule-x")

    def test_non_string_condition_raises(self) -> None:
        with pytest.raises(SigmaToWazuhError, match="condition"):
            sigma_to_wazuh_rule({"detection": {"selection": {}, "condition": 1}}, "rule-x")

    def test_empty_selections_raises(self) -> None:
        with pytest.raises(SigmaToWazuhError, match="no selections"):
            sigma_to_wazuh_rule({"detection": {"condition": "selection"}}, "rule-x")

    def test_parens_rejected(self) -> None:
        rule = {
            "detection": {
                "sel1": {"a": 1},
                "sel2": {"b": 2},
                "condition": "(sel1 and sel2)",
            }
        }
        with pytest.raises(SigmaToWazuhError, match="parenthesised"):
            sigma_to_wazuh_rule(rule, "rule-p")

    def test_unknown_token_raises(self) -> None:
        rule = {"detection": {"selection": {"a": 1}, "condition": "nope"}}
        with pytest.raises(SigmaToWazuhError, match="unknown token"):
            sigma_to_wazuh_rule(rule, "rule-u")

    def test_bad_selection_type_raises(self) -> None:
        rule = {"detection": {"selection": "not-a-dict", "condition": "selection"}}
        with pytest.raises(SigmaToWazuhError, match="must be a dict"):
            sigma_to_wazuh_rule(rule, "rule-bad")

    def test_unsupported_modifier_raises(self) -> None:
        rule = {"detection": {"selection": {"a|re": "x"}, "condition": "selection"}}
        with pytest.raises(SigmaToWazuhError, match="unsupported Sigma modifier"):
            sigma_to_wazuh_rule(rule, "rule-mod")

    def test_default_severity_is_medium_level_8(self) -> None:
        rule = {"detection": {"selection": {"a": 1}, "condition": "selection"}}
        xml = sigma_to_wazuh_rule(rule, "rule-sev")
        assert 'level="8"' in xml


# ──────────────────────────────────────────────────────────────────────────────
# push_custom_rule — mocked HTTP
# ──────────────────────────────────────────────────────────────────────────────


class TestPushCustomRule:
    def _setup_conops(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _conops_with(
            tmp_path,
            {"wazuh": {"url": "https://wazuh.example.com:55000", "auth": "bearer:WAZUH_TOKEN"}},
        )
        bind_run_workspace(monkeypatch, tmp_path)
        monkeypatch.setenv("WAZUH_TOKEN", "jwt-xyz")
        monkeypatch.delenv("DECEPTICON_ENGAGEMENT_SLUG", raising=False)

    def test_success_200(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self._setup_conops(tmp_path, monkeypatch)
        with patch("requests.put", return_value=_mock_response(200)) as mock_put:
            result = push_custom_rule("rule-1", "<group></group>", technique_id="T1110")
        assert result["status"] == "pushed"
        assert result["technique_id"] == "T1110"
        assert result["filename"].endswith(".xml")
        mock_put.assert_called_once()
        assert "overwrite=true" in mock_put.call_args[0][0]

    def test_missing_target_returns_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bind_run_workspace(monkeypatch, tmp_path)
        (tmp_path / "conops.json").write_text(json.dumps({"blue_team": {}}), encoding="utf-8")
        result = push_custom_rule("rule-1", "<group></group>")
        assert "error" in result

    def test_missing_url_or_auth_returns_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _conops_with(tmp_path, {"wazuh": {"url": "https://wazuh.example.com"}})
        bind_run_workspace(monkeypatch, tmp_path)
        result = push_custom_rule("rule-1", "<group></group>")
        assert "error" in result
        assert "auth" in result["error"]

    def test_http_4xx_returns_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self._setup_conops(tmp_path, monkeypatch)
        with patch("requests.put", return_value=_mock_response(403, "Forbidden")):
            result = push_custom_rule("rule-1", "<group></group>")
        assert "error" in result
        assert "403" in result["error"]

    def test_network_exception_returns_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._setup_conops(tmp_path, monkeypatch)
        with patch("requests.put", side_effect=ConnectionError("unreachable")):
            result = push_custom_rule("rule-1", "<group></group>")
        assert "error" in result
        assert "Wazuh PUT failed" in result["error"]
