from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from apyguard_action.sarif import build_sarif

SOURCE = "from app import router\n\n@router.get('/users')\ndef list_users():\n    return []\n"


def finding(**overrides: Any) -> dict[str, Any]:
    return {
        "categories": ["pii_data"],
        "sensitivityLevel": "high",
        "title": "Personal data endpoint detected",
        "description": "GET /users returns personal data.",
        "path": "/users",
        "method": "GET",
        "filePath": "app/users.py",
        "line": 3,
        **overrides,
    }


class BuildSarifTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name)
        source = self.workspace / "services/api/app/users.py"
        source.parent.mkdir(parents=True)
        source.write_text(SOURCE)

    def build(self, findings: list[dict[str, Any]]) -> tuple[dict[str, Any], int]:
        return build_sarif(findings, "services/api", self.workspace)

    def test_places_a_finding_on_its_route_line_in_the_repository(self) -> None:
        log, left_out = self.build([finding()])

        run = log["runs"][0]
        result = run["results"][0]
        location = result["locations"][0]["physicalLocation"]
        self.assertEqual(left_out, 0)
        self.assertEqual(location["artifactLocation"]["uri"], "services/api/app/users.py")
        self.assertEqual(
            location["region"],
            {"startLine": 3, "startColumn": 1, "endLine": 3, "endColumn": len("@router.get('/users')") + 1},
        )
        self.assertEqual(result["level"], "error")
        self.assertEqual(result["message"]["text"], "GET /users returns personal data.")
        rule = run["tool"]["driver"]["rules"][result["ruleIndex"]]
        self.assertEqual(rule["id"], result["ruleId"])
        self.assertEqual(rule["shortDescription"]["text"], "Personal data endpoint detected")
        self.assertEqual(rule["properties"]["security-severity"], "7.5")

    def test_findings_of_one_kind_and_sensitivity_share_a_rule(self) -> None:
        log, _ = self.build([
            finding(),
            finding(path="/profiles", method="POST"),
            finding(sensitivityLevel="low"),
        ])

        run = log["runs"][0]
        self.assertEqual([result["ruleIndex"] for result in run["results"]], [0, 0, 1])
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 2)
        self.assertEqual(run["results"][2]["level"], "note")

    def test_uses_the_first_line_when_the_engine_gives_none_or_one_past_the_file(self) -> None:
        log, _ = self.build([finding(line=None), finding(path="/other", line=99)])

        regions = [result["locations"][0]["physicalLocation"]["region"] for result in log["runs"][0]["results"]]
        self.assertEqual([region["startLine"] for region in regions], [1, 1])

    def test_leaves_out_findings_without_a_file_in_the_workspace(self) -> None:
        log, left_out = self.build([
            finding(filePath=None),
            finding(filePath="app/missing.py"),
            finding(filePath="../../outside.py"),
            finding(filePath="/etc/passwd"),
        ])

        self.assertEqual(left_out, 4)
        self.assertEqual(log["runs"][0]["results"], [])

    def fingerprints(self, findings: list[dict[str, Any]]) -> list[str]:
        log, _ = self.build(findings)
        return [result["partialFingerprints"]["primaryLocationLineHash"] for result in log["runs"][0]["results"]]

    def test_an_alert_keeps_its_fingerprint_when_its_route_moves(self) -> None:
        self.assertEqual(self.fingerprints([finding(line=3)]), self.fingerprints([finding(line=4)]))

    def test_findings_on_one_route_get_their_own_fingerprints(self) -> None:
        # A route defined twice in one file gives two duplicate_route findings on the same endpoint.
        first, second = self.fingerprints([finding(line=3), finding(line=4)])

        self.assertNotEqual(first, second)


if __name__ == "__main__":
    unittest.main()
