"""Sigma → Wazuh custom rule (Manager ``rules/files`` API push).

Wazuh rules are XML, matched by ANDing every ``<field>``/``<match>`` child
of a single ``<rule>`` element against one decoded event — there is no
boolean query language like Splunk SPL / Elastic Lucene / Sentinel KQL to
translate into (see those three converters' modules for the contrast).
This converter supports the same subset Detector actually emits
(``selection`` + ``condition: selection``, combined with ``and``/``or``,
optional ``modifiers: contains|startswith|endswith``):

- Selections joined by ``and`` collapse into one ``<rule>`` (every field
  clause becomes a sibling ``<field>``, which Wazuh evaluates as AND).
- Selections joined by ``or`` become sibling ``<rule>`` elements under the
  same ``<group>``, each independently able to fire the alert.
- ``not`` negates the field clause it prefixes via Wazuh's ``negate="yes"``.

Parenthesised nesting beyond that flat and/or/not structure is rejected
with ``SigmaToWazuhError`` — the same intentional scope limit as the other
three converters (see ``splunk.py``'s module docstring).
"""

from __future__ import annotations

import zlib
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

from decepticon.tools.defense.conops import (
    ConOpsLookupError,
    engagement_slug,
    resolve_auth_value,
    resolve_siem_target,
)


class SigmaToWazuhError(RuntimeError):
    """Raised when a Sigma rule contains a construct we can't translate."""


_SEVERITY_TO_LEVEL = {
    "informational": 3,
    "low": 5,
    "medium": 8,
    "high": 12,
    "critical": 15,
}

# Wazuh reserves rule ids 0-99999 for stock content; 100000-109999 is the
# documented range for operator-defined local rules. We derive a stable id
# in that range from the caller's rule_id string so the agent-facing
# signature stays a plain string, like the other three converters.
_LOCAL_RULE_BASE = 100500
_LOCAL_RULE_SPAN = 9000


def _rule_int_id(rule_id: str, offset: int) -> int:
    return _LOCAL_RULE_BASE + (zlib.crc32(rule_id.encode("utf-8")) % _LOCAL_RULE_SPAN) + offset


def _field_clause(field: str, modifier: str, value: Any, *, negate: bool) -> str:
    attrs = f'name="{_xml_escape(field)}" type="pcre2"'
    if negate:
        attrs += ' negate="yes"'
    if isinstance(value, list):
        text = "|".join(_xml_escape(str(v)) for v in value)
    else:
        text = _xml_escape(str(value))
    if modifier == "contains":
        pattern = text
    elif modifier == "startswith":
        pattern = f"^{text}"
    elif modifier == "endswith":
        pattern = f"{text}$"
    elif modifier in ("", "equals"):
        pattern = f"^{text}$"
    else:
        raise SigmaToWazuhError(f"unsupported Sigma modifier ``{modifier}``")
    return f"    <field {attrs}>{pattern}</field>"


def _selection_fields(selection: dict[str, Any], *, negate: bool) -> list[str]:
    clauses: list[str] = []
    for field, value in selection.items():
        base, modifier = (field.split("|", 1) + [""])[:2]
        clauses.append(_field_clause(base, modifier, value, negate=negate))
    return clauses


def sigma_to_wazuh_rule(
    sigma_rule: dict[str, Any],
    rule_id: str,
    description: str = "",
    severity: str = "medium",
) -> str:
    """Translate a Sigma rule dict into a Wazuh ``<group>`` XML fragment.

    One ``<rule>`` per top-level ``or`` branch; ``and``-joined selections
    within a branch merge into that branch's single ``<rule>``.
    """
    detection = sigma_rule.get("detection")
    if not isinstance(detection, dict):
        raise SigmaToWazuhError("Sigma rule is missing a ``detection`` block")
    condition = detection.get("condition")
    if not isinstance(condition, str):
        raise SigmaToWazuhError("Sigma rule ``detection.condition`` must be a string")
    selections = {k: v for k, v in detection.items() if k != "condition"}
    if not selections:
        raise SigmaToWazuhError("Sigma rule has no selections")
    if "(" in condition or ")" in condition:
        raise SigmaToWazuhError(
            "parenthesised conditions are not supported by the Wazuh converter "
            "(Wazuh rules have no boolean query language to express nested "
            "precedence in) — flatten to a single and/or/not chain"
        )

    or_branches: list[list[str]] = [[]]
    for tok in condition.split():
        lower = tok.lower()
        if lower == "or":
            or_branches.append([])
        elif lower == "and":
            continue
        elif lower == "not":
            or_branches[-1].append("not")
        else:
            if tok not in selections:
                raise SigmaToWazuhError(f"unknown token ``{tok}`` in condition")
            or_branches[-1].append(tok)

    rules_xml: list[str] = []
    level = _SEVERITY_TO_LEVEL.get(severity.lower(), 8)
    desc = _xml_escape(description or "Decepticon detection")
    for i, branch in enumerate(or_branches):
        field_clauses: list[str] = []
        negate_next = False
        for item in branch:
            if item == "not":
                negate_next = True
                continue
            selection = selections[item]
            if not isinstance(selection, dict):
                raise SigmaToWazuhError(f"selection ``{item}`` must be a dict")
            field_clauses.extend(_selection_fields(selection, negate=negate_next))
            negate_next = False
        if not field_clauses:
            raise SigmaToWazuhError("condition produced an empty rule branch")
        rules_xml.append(
            f'  <rule id="{_rule_int_id(rule_id, i)}" level="{level}">\n'
            + "\n".join(field_clauses)
            + f"\n    <description>{desc}</description>\n"
            "    <group>decepticon,</group>\n"
            "  </rule>"
        )

    return '<group name="decepticon,">\n' + "\n".join(rules_xml) + "\n</group>\n"


def push_custom_rule(
    rule_id: str,
    wazuh_rule_xml: str,
    *,
    technique_id: str = "",
) -> dict[str, Any]:
    """PUT a custom rule file to the Wazuh Manager rules API (overwrite=true).

    Requires ConOps.blue_team.wazuh with ``url`` (Manager API base URL) and
    ``auth``. Unlike Splunk/Elastic/Sentinel, the Wazuh API authenticates via
    a short-lived JWT obtained out-of-band from ``POST
    /security/user/authenticate`` — resolve that token and store it behind
    the ConOps ``auth`` env-var reference like the other targets; refresh it
    before re-running an engagement since it expires.
    """
    try:
        target = resolve_siem_target("wazuh")
    except ConOpsLookupError as exc:
        return {"error": str(exc)}

    url = target.get("url")
    auth_spec = target.get("auth")
    if not url or not auth_spec:
        return {"error": "ConOps.blue_team.wazuh missing ``url`` or ``auth``"}
    try:
        token = resolve_auth_value(auth_spec)
    except ConOpsLookupError as exc:
        return {"error": str(exc)}

    tagged_id = f"decepticon-eng-{engagement_slug()}-{rule_id}"
    filename = f"{tagged_id}.xml"

    try:
        import requests  # noqa: PLC0415
    except ImportError:
        return {"error": "``requests`` not installed in langgraph container"}

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/octet-stream",
    }
    endpoint = url.rstrip("/") + f"/rules/files/{filename}?overwrite=true"
    try:
        resp = requests.put(
            endpoint, headers=headers, data=wazuh_rule_xml.encode("utf-8"), timeout=15
        )
    except Exception as exc:  # noqa: BLE001
        return {"error": f"Wazuh PUT failed: {exc!r}"}

    if resp.status_code >= 400:
        return {
            "error": f"Wazuh returned HTTP {resp.status_code}",
            "body": resp.text[:1000],
        }
    return {
        "status": "pushed",
        "rule_id": tagged_id,
        "filename": filename,
        "engagement_slug": engagement_slug(),
        "technique_id": technique_id,
        "note": "ruleset reload required: PUT /manager/restart",
    }
