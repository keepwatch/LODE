"""End-to-end test suite for LODE GUID collection/rule linting, conditional approval policy, rule removal gate, GitHub source links, taxonomy/governance APIs, solo-testing review evaluator, and OCSF pipeline."""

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
from lode.approvals import build_taxonomy_proposal_url, evaluate_pr_reviews
from lode.cli import cli
from lode.linting import LintContext, LintRegistry, default_registry
import lode.linting.builtin_rules as builtin_rules
from lode.models import DetectionRule, LintIssue, RuleCollection
from lode.store import DetectionStore


COL_1_GUID = "11f4a8e0-7c21-4b93-8d52-6a90e3c1b001"
COL_2_GUID = "22b7c3d1-9e45-4a18-b630-4f81d2a9c002"
COL_3_GUID = "33d9e5f2-1a64-4c82-9e71-8b23f4e0d003"
COL_4_GUID = "44e1f6a3-3b87-4d29-a184-2c56a7b8e004"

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


def test_collection_and_rule_ids_must_be_valid_guids(temp_detections_dir: Path) -> None:
    """Non-GUID collection_id and rule_id are rejected by SYNTAX-ID-REQUIRED."""
    store = DetectionStore(temp_detections_dir)
    ctx = LintContext(
        approved_taxonomies=store.approved_values(),
        raw_taxonomies=store.load_taxonomies(),
        existing_collections=store.list_collections(),
    )
    invalid_col = RuleCollection(
        collection_id="COL-NOT-A-GUID",
        title="Non-GUID Collection Check",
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
    assert any(i.field == "collection_id" and "GUID/UUID" in i.message for i in report.issues)
    assert any(i.field == "rule_id" and "GUID/UUID" in i.message for i in report.issues)


def test_default_schedule_and_window_mismatch_warning(temp_detections_dir: Path) -> None:
    """Default hourly schedule (0 * * * *, -75m -> -15m) passes cleanly; 60m cron with -30m -> now warns."""
    default_col = RuleCollection(
        title="Default Schedule Check",
        category="Execution (TA0002)",
        priority="Medium",
        analyst_instructions="Investigate process tree.",
        rules=[],
    )
    assert default_col.cron_pattern == "0 * * * *"
    assert default_col.start_time == "-75m"
    assert default_col.end_time == "-15m"

    store = DetectionStore(temp_detections_dir)
    ctx = LintContext(
        approved_taxonomies=store.approved_values(),
        raw_taxonomies=store.load_taxonomies(),
        existing_collections=store.list_collections(),
    )
    default_rep = default_registry.lint_collection(default_col, ctx)
    assert default_rep.valid is True
    assert "SCHED-WINDOW-MISMATCH" not in [i.rule_code for i in default_rep.issues]
    assert any(i.field == "rules" and i.severity == "warning" for i in default_rep.issues)

    col4 = store.get_collection(COL_4_GUID)
    assert col4 is not None
    report = default_registry.lint_collection(col4, ctx)
    assert report.valid is True
    assert report.error_count == 0
    assert "SCHED-WINDOW-MISMATCH" in [i.rule_code for i in report.issues]


def test_lint_rules_include_checked_fields_and_github_source_links(client: TestClient) -> None:
    """GET /api/lint/rules exposes checked_fields, source_file, line range, and github_url."""
    res = client.get("/api/lint/rules")
    assert res.status_code == 200
    rules = res.json()["rules"]
    codes = {r["code"]: r for r in rules}
    assert "SYNTAX-ID-REQUIRED" in codes
    assert "META-ANALYST-INSTRUCTIONS" in codes
    for code in ("SYNTAX-ID-REQUIRED", "SCHED-WINDOW-MISMATCH", "META-ANALYST-INSTRUCTIONS"):
        r = codes[code]
        assert isinstance(r["checked_fields"], list) and len(r["checked_fields"]) >= 1
        assert r["source_file"].startswith("lode/linting/")
        assert r["github_url"].startswith("https://github.com/keepwatch/LODE/blob/main/lode/linting/")
        assert "#L" in r["github_url"]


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
        checked_fields=["query"],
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
    """Search returns flat joined rule+collection records with GUID IDs and supports column-subset export."""
    res = client.get("/api/rules", params={"q": "MiniDump", "rule_type": "Sigma"})
    assert res.status_code == 200
    payload = res.json()
    assert payload["matched_count"] == 1
    row = payload["rules"][0]
    assert row["rule_id"] == SIGMA_MINIDUMP_GUID
    assert row["collection_id"] == COL_1_GUID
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


def test_conditional_approval_rule_removal_and_github_urls(client: TestClient) -> None:
    """Verify conditional approvals including Manager gate on rule removal."""
    col1 = client.get(f"/api/collections/{COL_1_GUID}").json()["collection"]

    # 1. Modify existing rule query + analyst instructions -> direct save (no peer review required)
    col1["analyst_instructions"] = "Updated instructions without changing mode."
    col1["rules"][0]["query"] = col1["rules"][0]["query"] + "\n| head 50"
    direct_res = client.post("/api/collections", json={"collection": col1})
    assert direct_res.status_code == 200
    direct_body = direct_res.json()
    assert direct_body["outcome"] == "saved_directly"
    assert direct_body["github"]["approval_label"] == "approval:auto-merge"
    assert "<!-- lode-proposal-v1 kind=collection -->" in direct_body["github"]["issue_markdown"]
    assert "https://github.com/keepwatch/LODE/issues/new?" in direct_body["github"]["issue_to_pr_url"]

    # 2. Removing an existing platform rule -> Manager Approval
    remove_attempt = json.loads(json.dumps(col1))
    remove_attempt["rules"] = [r for r in remove_attempt["rules"] if r["rule_id"] != XQL_LSASS_GUID]
    rm_res = client.post("/api/collections", json={"collection": remove_attempt})
    assert rm_res.status_code == 200
    rm_body = rm_res.json()
    assert rm_body["outcome"] == "queued_for_github_review"
    assert rm_body["required_role"] == "manager"
    assert rm_body["github"]["approval_label"] == "approval:manager"
    assert any("Removing platform rule" in reason for reason in rm_body["reasons"])

    # 3. Moving active running rule -> 'disabled' triggers Peer Approval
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

    # 4. Adding a brand-new GUID rule triggers Manager Approval
    col2 = client.get(f"/api/collections/{COL_2_GUID}").json()["collection"]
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

    # 5. Promoting existing 'test' rule to 'alert' triggers Peer Approval
    col3 = client.get(f"/api/collections/{COL_3_GUID}").json()["collection"]
    for r in col3["rules"]:
        if r["rule_id"] == SIGMA_IAM_TEST_GUID:
            r["result_mode"] = "alert"
    alert_res = client.post("/api/collections", json={"collection": col3})
    assert alert_res.status_code == 200
    assert alert_res.json()["outcome"] == "queued_for_github_review"
    assert alert_res.json()["required_role"] == "peer"


def test_taxonomy_and_governance_endpoints_and_proposal_urls(client: TestClient) -> None:
    """Verify PUT /api/taxonomies, GET/PUT /api/governance, and compact taxonomy proposal URL builder."""
    tax_res = client.get("/api/taxonomies")
    assert tax_res.status_code == 200
    tax = tax_res.json()["taxonomies"]
    assert "governance" in tax_res.json()
    tax["result_modes"][0]["description"] = "Updated SOC alert definition."
    put_res = client.put("/api/taxonomies", json={"taxonomies": tax})
    assert put_res.status_code == 200
    assert put_res.json()["taxonomies"]["result_modes"][0]["description"] == "Updated SOC alert definition."

    prop_url = build_taxonomy_proposal_url("result_modes", tax["result_modes"])
    assert "<!-- lode-proposal-v1 kind=taxonomy_section section=result_modes -->" in prop_url["issue_markdown"]
    assert "https://github.com/keepwatch/LODE/issues/new?" in prop_url["issue_to_pr_url"]

    gov_res = client.get("/api/governance")
    assert gov_res.status_code == 200
    gov = gov_res.json()["governance"]
    gov["solo_testing_mode"]["active_role_for_keepwatch"] = "peer"
    gov_put = client.put("/api/governance", json={"governance": gov})
    assert gov_put.status_code == 200
    assert gov_put.json()["governance"]["solo_testing_mode"]["active_role_for_keepwatch"] == "peer"


def test_evaluate_pr_reviews_solo_testing_roles() -> None:
    """Solo-testing mode lets @keepwatch simulate manager, peer, and contributor approval gates."""
    approval = [{"user": {"login": "keepwatch"}, "state": "APPROVED"}]

    gov_mgr = {
        "solo_testing_mode": {"enabled": True, "active_role_for_keepwatch": "manager", "allow_proposer_self_approval": True},
        "managers": ["keepwatch"],
        "peers": ["keepwatch"],
    }
    assert evaluate_pr_reviews("manager", approval, "keepwatch", gov_mgr)["state"] == "success"
    assert evaluate_pr_reviews("peer", approval, "keepwatch", gov_mgr)["state"] == "success"

    gov_peer = {
        "solo_testing_mode": {"enabled": True, "active_role_for_keepwatch": "peer", "allow_proposer_self_approval": True},
        "managers": ["keepwatch"],
        "peers": ["keepwatch"],
    }
    assert evaluate_pr_reviews("peer", approval, "keepwatch", gov_peer)["state"] == "success"
    assert evaluate_pr_reviews("manager", approval, "keepwatch", gov_peer)["state"] == "failure"

    gov_contrib = {
        "solo_testing_mode": {"enabled": True, "active_role_for_keepwatch": "contributor", "allow_proposer_self_approval": True},
        "managers": ["keepwatch"],
        "peers": ["keepwatch"],
    }
    assert evaluate_pr_reviews("peer", approval, "keepwatch", gov_contrib)["state"] == "failure"
    assert evaluate_pr_reviews("manager", approval, "keepwatch", gov_contrib)["state"] == "failure"
    assert evaluate_pr_reviews(None, [], "keepwatch", gov_contrib)["state"] == "success"


def test_build_static_site_cli(temp_detections_dir: Path, tmp_path: Path) -> None:
    """`lode build-site` compiles a standalone interactive GitHub Pages bundle with no fake proposals."""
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
    bundle = json.loads((out_site / "data" / "bundle.json").read_text(encoding="utf-8"))
    assert bundle["proposals"] == []
    assert "governance" in bundle
    assert any(r["code"] == "META-ANALYST-INSTRUCTIONS" for r in bundle["lint_rules"])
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
