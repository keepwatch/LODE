"""End-to-end test suite for LODE GUID linting, conditional approval policy, zero-token GitHub URL builder, joined search/export, static site build, and OCSF pipeline."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
import shutil

from click.testing import CliRunner
from fastapi.testclient import TestClient
import pytest

from lode.api import create_app
from lode.cli import cli
from lode.linting import LintContext, LintRegistry, default_registry
import lode.linting.builtin_rules as builtin_rules
from lode.models import DetectionRule, LintIssue, RuleCollection
from lode.store import DetectionStore


SIGMA_MINIDUMP_GUID = "a7c93e14-6b28-4f55-9d13-2e84f1a9c102"
XQL_LSASS_GUID = "5f2b8d91-1c47-4a83-b6e5-7d39c0e2a103"
SIGMA_IAM_TEST_GUID = "6f4c2b85-0d73-4e91-a5c2-8b90d3f6a302"
DISABLED_SHADOW_GUID = "4b0a6c71-9e28-4d53-8a42-9c18f5e3b502"


@pytest.fixture()
def temp_detections_dir(tmp_path: Path) -> Path:
    src = Path(__file__).resolve().parent.parent / "detections"
    dst = tmp_path / "detections"
    shutil.copytree(src, dst)
    for p in (dst / "proposals").glob("*.yaml"):
        p.unlink()
    return dst


@pytest.fixture()
def client(temp_detections_dir: Path) -> TestClient:
    app = create_app(temp_detections_dir)
    return TestClient(app)


def test_rule_id_must_be_valid_guid(temp_detections_dir: Path) -> None:
    """Non-GUID rule_ids are rejected by SYNTAX-ID-REQUIRED before CI."""
    store = DetectionStore(temp_detections_dir)
    ctx = LintContext(
        approved_taxonomies=store.approved_values(),
        raw_taxonomies=store.load_taxonomies(),
        existing_collections=store.list_collections(),
    )
    invalid_col = RuleCollection(
        collection_id="COL-999",
        title="Non-GUID Rule Check",
        category="Execution (TA0002)",
        priority="High",
        rules=[
            DetectionRule(
                rule_id="RULE-NOT-A-GUID",
                rule_type="Splunk",
                data_source="Sysmon Operational (Windows)",
                result_mode="test",
                query="index=win_sysmon EventCode=1",
            )
        ],
    )
    report = default_registry.lint_collection(invalid_col, ctx)
    assert report.valid is False
    assert any(i.field == "rule_id" and "GUID/UUID" in i.message for i in report.issues)


def test_cron_and_lookback_mismatch_warning(temp_detections_dir: Path) -> None:
    """Running every 60 minutes ('0 * * * *') with '-30m' to 'now' emits SCHED-WINDOW-MISMATCH warning."""
    store = DetectionStore(temp_detections_dir)
    col4 = store.get_collection("COL-004")
    assert col4 is not None

    ctx = LintContext(
        approved_taxonomies=store.approved_values(),
        raw_taxonomies=store.load_taxonomies(),
        existing_collections=store.list_collections(),
    )
    report = default_registry.lint_collection(col4, ctx)
    assert report.valid is True
    assert report.error_count == 0
    assert "SCHED-WINDOW-MISMATCH" in [i.rule_code for i in report.issues]


def test_extensible_custom_lint_rule_registration(temp_detections_dir: Path) -> None:
    """Engineers can register custom syntax rules dynamically on a LintRegistry."""
    store = DetectionStore(temp_detections_dir)
    reg = LintRegistry()

    @reg.register(
        code="CUSTOM-NO-SELECT-STAR",
        name="Disallow Unbounded Wildcard Index",
        description="Blocks index=* in Splunk queries.",
        default_severity="error",
        scope="query",
    )
    def _no_wildcard_index(col: RuleCollection, _ctx: LintContext) -> list[LintIssue]:
        issues: list[LintIssue] = []
        for r in col.rules:
            if "index=*" in r.query:
                issues.append(
                    LintIssue(
                        rule_code="CUSTOM-NO-SELECT-STAR",
                        severity="error",
                        field="query",
                        target_id=r.rule_id,
                        message="Unbounded index=* is prohibited.",
                    )
                )
        return issues

    bad_col = RuleCollection(
        collection_id="COL-900",
        title="Wildcard Test",
        category="Execution (TA0002)",
        techniques=[],
        priority="Medium",
        rules=[
            DetectionRule(
                rule_type="Splunk",
                data_source="Sysmon Operational (Windows)",
                result_mode="test",
                query="index=* EventCode=1",
            )
        ],
    )
    ctx = LintContext(
        approved_taxonomies=store.approved_values(),
        raw_taxonomies=store.load_taxonomies(),
        existing_collections=[],
    )
    report = reg.lint_collection(bad_col, ctx)
    assert report.valid is False
    assert report.issues[0].rule_code == "CUSTOM-NO-SELECT-STAR"


def test_sigma_syntax_linter_catches_invalid_condition() -> None:
    col = RuleCollection(
        collection_id="COL-901",
        title="Bad Sigma Condition",
        category="Execution (TA0002)",
        priority="High",
        rules=[
            DetectionRule(
                rule_type="Sigma",
                data_source="Sysmon Operational (Windows)",
                result_mode="test",
                query=(
                    "title: Demo\n"
                    "logsource:\n  product: windows\n"
                    "detection:\n  sel_a:\n    CommandLine|contains: 'whoami'\n"
                    "  condition: sel_a and undefined_block\n"
                ),
            )
        ],
    )
    issues = builtin_rules.check_backend_query_syntax(
        col,
        LintContext(approved_taxonomies={}, raw_taxonomies={}, existing_collections=[]),
    )
    assert any("undefined selection 'undefined_block'" in i.message for i in issues)


def test_joined_search_and_column_subset_export(client: TestClient) -> None:
    """Search returns flat joined rule+collection records with GUID rule_id and supports column-subset export."""
    res = client.get("/api/rules", params={"q": "MiniDump", "rule_type": "Sigma"})
    assert res.status_code == 200
    payload = res.json()
    assert payload["matched_count"] == 1
    row = payload["rules"][0]
    assert row["rule_id"] == SIGMA_MINIDUMP_GUID
    assert row["collection_id"] == "COL-001"
    assert row["computed_alert_name"] == "LSASS Memory Credential Dumping - Comsvcs MiniDump CLI [Sigma]"
    assert row["effective_priority"] == "High"
    assert row["collection_priority"] == "Critical"

    exp = client.post(
        "/api/export",
        json={
            "format": "csv",
            "scope": "filtered",
            "field_filters": {"category": "Credential Access"},
            "columns": ["rule_id", "collection_id", "computed_alert_name", "effective_priority"],
        },
    )
    assert exp.status_code == 200
    parsed_csv = list(csv.DictReader(io.StringIO(exp.text)))
    assert len(parsed_csv) == 5
    assert list(parsed_csv[0].keys()) == [
        "rule_id",
        "collection_id",
        "computed_alert_name",
        "effective_priority",
    ]


def test_conditional_approval_and_zero_token_github_urls(client: TestClient) -> None:
    """Verify conditional approval classification and pre-filled GitHub branch/PR URL generation:
    1) Modifying existing rule logic/metadata saves directly (`approval:auto-merge`).
    2) Moving active running rule to 'disabled' or 'test' queues for Peer review (`approval:peer`).
    3) Promoting existing rule to 'alert' queues for Peer review (`approval:peer`).
    4) Adding a new rule GUID queues for Manager review (`approval:manager`).
    """
    col1 = client.get("/api/collections/COL-001").json()["collection"]

    # 1. Modify existing rule query + analyst instructions -> direct save (no peer review required)
    col1["analyst_instructions"] = "Updated instructions without changing mode."
    col1["rules"][0]["query"] = col1["rules"][0]["query"] + "\n| head 50"
    direct_res = client.post("/api/collections", json={"collection": col1})
    assert direct_res.status_code == 200
    direct_body = direct_res.json()
    assert direct_body["outcome"] == "saved_directly"
    assert direct_body["github"]["approval_label"] == "approval:auto-merge"
    assert "https://github.com/keepwatch/LODE/issues/new?" in direct_body["github"]["issue_to_pr_url"]
    assert "https://github.com/keepwatch/LODE/new/main?" in direct_body["github"]["web_fork_pr_url"]

    # 2. Moving active running rule ('correlate', has_run_active=True) -> 'disabled' triggers Peer Approval
    disable_attempt = json.loads(json.dumps(col1))
    for r in disable_attempt["rules"]:
        if r["rule_id"] == XQL_LSASS_GUID:
            r["result_mode"] = "disabled"
    peer_res = client.post("/api/collections", json={"collection": disable_attempt})
    assert peer_res.status_code == 200
    peer_body = peer_res.json()
    assert peer_body["outcome"] == "queued_for_github_review"
    assert peer_body["required_role"] == "peer"
    assert peer_body["github"]["approval_label"] == "approval:peer"

    # 3. Adding a brand-new GUID rule triggers Manager Approval
    col2 = client.get("/api/collections/COL-002").json()["collection"]
    col2["rules"].append(
        {
            "rule_id": "f9a12b4c-8d73-4e21-9a10-3c4b5d6e7f80",
            "suffix": "New Elastic OAuth Rule",
            "rule_type": "Elastic",
            "data_source": "Okta System Log",
            "result_mode": "test",
            "priority_override": None,
            "released": False,
            "has_run_active": False,
            "query": 'FROM logs-okta* | WHERE event.action == "user.session.start"',
            "extensions": {},
        }
    )
    mgr_res = client.post("/api/collections", json={"collection": col2})
    assert mgr_res.status_code == 200
    mgr_body = mgr_res.json()
    assert mgr_body["outcome"] == "queued_for_github_review"
    assert mgr_body["required_role"] == "manager"
    assert mgr_body["github"]["approval_label"] == "approval:manager"

    # 4. Promoting existing 'test' rule to 'alert' triggers Peer Approval
    col3 = client.get("/api/collections/COL-003").json()["collection"]
    for r in col3["rules"]:
        if r["rule_id"] == SIGMA_IAM_TEST_GUID:
            r["result_mode"] = "alert"
    alert_res = client.post("/api/collections", json={"collection": col3})
    assert alert_res.status_code == 200
    assert alert_res.json()["outcome"] == "queued_for_github_review"
    assert alert_res.json()["required_role"] == "peer"


def test_build_static_site_cli(temp_detections_dir: Path, tmp_path: Path) -> None:
    """`lode build-site` compiles a standalone interactive GitHub Pages demo bundle."""
    out_site = tmp_path / "site_out"
    runner = CliRunner()
    res = runner.invoke(
        cli,
        [
            "build-site",
            "--detections-dir",
            str(temp_detections_dir),
            "--output-dir",
            str(out_site),
            "--repo",
            "keepwatch/LODE",
        ],
    )
    assert res.exit_code == 0
    assert (out_site / "index.html").exists()
    assert (out_site / "data" / "bundle.json").exists()
    html = (out_site / "index.html").read_text(encoding="utf-8")
    assert "window.__LODE_STATIC_BUNDLE__" in html
    assert SIGMA_MINIDUMP_GUID in html


def test_sigma_conversion_ocsf_unification_and_result_mode_handlers(client: TestClient) -> None:
    """Execute GUID Sigma rule across target backends and verify OCSF v1.1 mapping + SOAR mode output."""
    exec_res = client.post(f"/api/execute/{SIGMA_MINIDUMP_GUID}", json={"target_backend": "XSIAM"})
    assert exec_res.status_code == 200
    body = exec_res.json()
    assert body["converted_from_sigma"] is True
    assert body["destination_backend"] == "XSIAM"
    assert "dataset = xdr_data" in body["compiled_query"]
    assert body["job"]["healthy"] is True

    finding = body["ocsf_findings"][0]
    assert finding["class_uid"] == 2004
    assert finding["finding_info"]["analytic"]["uid"] == SIGMA_MINIDUMP_GUID
    assert finding["severity"] == "High"

    disabled_res = client.post(f"/api/execute/{DISABLED_SHADOW_GUID}")
    assert disabled_res.status_code == 200
    assert disabled_res.json()["skipped"] is True
