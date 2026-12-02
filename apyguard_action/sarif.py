"""APIScout findings as a SARIF 2.1.0 log, the format GitHub code scanning reads."""
from __future__ import annotations

import hashlib
import json
import posixpath
from pathlib import Path
from typing import Any

from apyguard_action.report import severity_of

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_NAME = "ApyGuard APIScout"
INFORMATION_URI = "https://github.com/ApyGuard/apyguard-action"
LEVELS = {"High": "error", "Medium": "warning", "Low": "note", "Informational": "note"}
# GitHub shows 7.0-8.9 as High, 4.0-6.9 as Medium and 0.1-3.9 as Low; a rule without one has no
# security severity.
SECURITY_SEVERITIES = {"High": "7.5", "Medium": "5.0", "Low": "2.0"}
# What each APIScout category means, and what to check, for the rule's description and help.
CATEGORY_TEXTS = {
    "administrative": (
        (
            "The endpoint looks administrative or internal: its route, operation, tags or parameters "
            "mention admin, internal or debug use, roles or permissions."
        ),
        "Restrict it to the roles that need it and keep internal endpoints off the public surface.",
    ),
    "authentication": (
        "The endpoint handles sign-in, sessions, tokens or passwords.",
        "Check its rate limiting, how it handles credentials and tokens, and how long tokens live.",
    ),
    "pii_data": (
        (
            "The endpoint's route, parameters, models or tags point to personal data such as email "
            "addresses, phone numbers or identity numbers."
        ),
        (
            "Check that it requires authentication, that callers reach only their own records, and that "
            "responses carry only the fields the caller needs."
        ),
    ),
    "undocumented_endpoint": (
        "The endpoint is in the source code but missing from the project's OpenAPI document.",
        (
            "Add it to the OpenAPI document so it is reviewed and tested, or remove it if it should not "
            "be exposed."
        ),
    ),
    "deprecated_version": (
        "An older version of the route is still exposed while a newer version exists.",
        "Confirm that clients still need the older version; otherwise retire it.",
    ),
    "duplicate_route": (
        "The same method and path are defined more than once, so one handler may shadow another.",
        "Remove the duplicate or make the override explicit.",
    ),
}


def build_sarif(findings: list[dict[str, Any]], project_path: str, workspace: Path) -> tuple[dict[str, Any], int]:
    """The SARIF log, and how many findings were left out for having no source file in the workspace.

    Code scanning shows a result only at a file and line, so a finding without one is left out.
    """
    rules: list[dict[str, Any]] = []
    rule_indexes: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    occurrences: dict[str, int] = {}
    lines_by_file: dict[str, list[str]] = {}
    left_out = 0

    for finding in findings:
        uri = _repository_path(finding.get("filePath"), project_path, workspace)
        if uri is None:
            left_out += 1
            continue
        if uri not in lines_by_file:
            text = (workspace / uri).read_text(encoding="utf-8", errors="replace")
            lines_by_file[uri] = text.splitlines()
        source_lines = lines_by_file[uri]

        severity = severity_of(finding)
        categories = [str(category) for category in finding.get("categories") or []]
        rule_id = f"apiscout/{'+'.join(categories) or 'finding'}/{severity.lower()}"
        if rule_id not in rule_indexes:
            rule_indexes[rule_id] = len(rules)
            rules.append(_rule(rule_id, finding, categories, severity))

        line = finding.get("line")
        if not isinstance(line, int) or not 1 <= line <= len(source_lines):
            # The engine gives no line for an endpoint read from a spec file.
            line = 1
        line_text = source_lines[line - 1] if source_lines else ""

        # The alert follows the endpoint, not the text on its line: GitHub would otherwise hash the
        # line, and editing a route's decorator would turn its finding into a new alert.
        identity = "|".join([rule_id, str(finding.get("method") or "").upper(), str(finding.get("path")), uri])
        occurrences[identity] = occurrences.get(identity, 0) + 1
        fingerprint = f"{hashlib.sha256(identity.encode('utf-8')).hexdigest()[:16]}:{occurrences[identity]}"

        results.append({
            "ruleId": rule_id,
            "ruleIndex": rule_indexes[rule_id],
            "level": LEVELS[severity],
            "message": {"text": finding.get("description") or finding["title"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                    "region": {
                        "startLine": line,
                        "startColumn": 1,
                        "endLine": line,
                        "endColumn": len(line_text) + 1,
                    },
                },
            }],
            "partialFingerprints": {"primaryLocationLineHash": fingerprint},
        })

    log = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "informationUri": INFORMATION_URI, "rules": rules}},
            "results": results,
        }],
    }
    return log, left_out


def write_sarif(path: Path, log: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(log, indent=2) + "\n", encoding="utf-8")


def _rule(rule_id: str, finding: dict[str, Any], categories: list[str], severity: str) -> dict[str, Any]:
    texts = [
        CATEGORY_TEXTS.get(category, (f"APIScout labelled the endpoint {category}.", "Review the endpoint."))
        for category in categories
    ] or [("APIScout flagged the endpoint.", "Review the endpoint.")]
    properties: dict[str, Any] = {"tags": ["security", "api", *categories]}
    if severity in SECURITY_SEVERITIES:
        properties["security-severity"] = SECURITY_SEVERITIES[severity]
    return {
        "id": rule_id,
        "shortDescription": {"text": finding["title"]},
        "fullDescription": {"text": " ".join(description for description, _ in texts)},
        "help": {"text": " ".join(advice for _, advice in texts)},
        "defaultConfiguration": {"level": LEVELS[severity]},
        "properties": properties,
    }


def _repository_path(file_path: object, project_path: str, workspace: Path) -> str | None:
    """The finding's file relative to the repository root, or None when it is not a file there.

    The engine writes paths relative to the project folder it scanned.
    """
    if not isinstance(file_path, str) or not file_path:
        return None
    joined = posixpath.normpath(posixpath.join(project_path, file_path))
    if posixpath.isabs(joined) or joined == ".." or joined.startswith("../"):
        return None
    return joined if (workspace / joined).is_file() else None
