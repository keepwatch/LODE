"""Command-line interface for LODE CI/CD pipelines, static GitHub Pages builds, linting, PR classification, and execution."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import click
import uvicorn
import yaml

from lode.approvals import DEFAULT_GITHUB_REPO, evaluate_collection_change, evaluate_pr_reviews
from lode.execution.runner import ExecutionPipelineRunner
from lode.linting import LintContext, default_registry
from lode.models import RuleCollection
from lode.search_export import (
    EXPORTABLE_COLUMNS,
    export_joined_rules_csv,
    export_joined_rules_json,
    search_joined_rules,
)
from lode.store import DetectionStore


@click.group()
def cli() -> None:
    """LODE — Library of Detection Engineering CLI."""


@cli.command("lint")
@click.option("--detections-dir", default=None, help="Path to detections directory.")
@click.option("--plugins-dir", default=None, help="Optional directory of extra lint rule Python plugins.")
@click.option("--strict-warnings", is_flag=True, help="Exit non-zero on warnings as well as errors.")
def lint_cmd(detections_dir: str | None, plugins_dir: str | None, strict_warnings: bool) -> None:
    """Lint all Detection-as-Code YAML collections before or during CI."""
    store = DetectionStore(detections_dir)
    if plugins_dir:
        loaded = default_registry.load_plugin_directory(plugins_dir)
        click.echo(f"Loaded {loaded} custom lint plugin module(s) from {plugins_dir}")

    collections = store.list_collections()
    ctx = LintContext(
        approved_taxonomies=store.approved_values(),
        raw_taxonomies=store.load_taxonomies(),
        existing_collections=collections,
    )

    total_errors = 0
    total_warnings = 0
    for col in collections:
        report = default_registry.lint_collection(col, ctx)
        total_errors += report.error_count
        total_warnings += report.warning_count
        for issue in report.issues:
            prefix = "ERROR" if issue.severity == "error" else "WARN "
            target = issue.target_id or col.collection_id
            click.echo(f"[{prefix}] {issue.rule_code} ({target}.{issue.field}): {issue.message}")

    click.echo(
        f"Linted {len(collections)} collection(s): {total_errors} error(s), {total_warnings} warning(s)."
    )
    if total_errors > 0 or (strict_warnings and total_warnings > 0):
        sys.exit(1)


@cli.command("classify-change")
@click.option("--before", "before_path", default=None, help="Path to base YAML collection file (omit if new).")
@click.option("--after", "after_path", required=True, help="Path to proposed YAML collection file.")
def classify_change_cmd(before_path: str | None, after_path: str) -> None:
    """Classify conditional approval tier (auto-merge vs peer vs manager) for a collection diff in CI."""
    before_col: RuleCollection | None = None
    if before_path and Path(before_path).exists():
        raw_before = yaml.safe_load(Path(before_path).read_text(encoding="utf-8"))
        if raw_before:
            before_col = RuleCollection.model_validate(raw_before)

    raw_after = yaml.safe_load(Path(after_path).read_text(encoding="utf-8"))
    after_col = RuleCollection.model_validate(raw_after)

    role, reasons, affected_ids = evaluate_collection_change(before_col, after_col)
    label = (
        "approval:manager"
        if role == "manager"
        else "approval:peer"
        if role == "peer"
        else "approval:auto-merge"
    )
    click.echo(
        json.dumps(
            {
                "collection_id": after_col.collection_id,
                "required_role": role,
                "approval_label": label,
                "affected_rule_ids": affected_ids,
                "reasons": reasons,
            },
            indent=2,
        )
    )


@cli.command("evaluate-pr-gate")
@click.option("--base-sha", required=True, help="Base commit SHA for git diff.")
@click.option("--head-sha", required=True, help="Head commit SHA for git diff.")
@click.option("--reviews-json", default="", help="Path to JSON file containing GitHub PR reviews array.")
@click.option("--proposer-login", default="", help="GitHub username of PR author.")
@click.option("--detections-dir", default=None, help="Path to detections directory.")
def evaluate_pr_gate_cmd(
    base_sha: str,
    head_sha: str,
    reviews_json: str,
    proposer_login: str,
    detections_dir: str | None,
) -> None:
    """Classify changed detection/taxonomy/governance files and evaluate GitHub PR reviews."""
    store = DetectionStore(detections_dir)
    # Read governance from base commit if available so a PR cannot lower its own review gate
    governance = store.load_governance()
    base_gov = subprocess.run(
        ["git", "show", f"{base_sha}:detections/governance.yaml"],
        capture_output=True,
        text=True,
    )
    if base_gov.returncode == 0 and base_gov.stdout.strip():
        loaded_base_gov = yaml.safe_load(base_gov.stdout)
        if isinstance(loaded_base_gov, dict):
            default_solo = governance.get("solo_testing_mode") or {}
            governance = {
                **governance,
                **loaded_base_gov,
                "solo_testing_mode": {
                    **default_solo,
                    **(loaded_base_gov.get("solo_testing_mode") or {}),
                },
            }

    diff_res = subprocess.run(
        ["git", "diff", "--name-status", base_sha, head_sha, "--", "detections/"],
        capture_output=True,
        text=True,
        check=True,
    )

    highest_role: str | None = None
    reasons: list[str] = []

    def _bump(role: str | None) -> None:
        nonlocal highest_role
        if role == "manager":
            highest_role = "manager"
        elif role == "peer" and highest_role != "manager":
            highest_role = "peer"

    for line in diff_res.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status = parts[0]
        rel_path = parts[-1]
        old_path = parts[1] if status.startswith("R") and len(parts) >= 3 else rel_path

        if rel_path == "detections/taxonomies.yaml" or old_path == "detections/taxonomies.yaml":
            _bump("manager")
            reasons.append("Modifying approved field lists (detections/taxonomies.yaml) requires Manager Approval.")
            continue
        if rel_path == "detections/governance.yaml" or old_path == "detections/governance.yaml":
            _bump("manager")
            reasons.append("Modifying reviewer governance (detections/governance.yaml) requires Manager Approval.")
            continue
        if not (rel_path.startswith("detections/collections/") or old_path.startswith("detections/collections/")):
            continue
        if not (rel_path.endswith(".yaml") or rel_path.endswith(".yml") or old_path.endswith(".yaml") or old_path.endswith(".yml")):
            continue

        if status.startswith("D"):
            _bump("manager")
            reasons.append(f"Deleting collection file '{rel_path}' requires Manager Approval.")
            continue

        before_proc = subprocess.run(
            ["git", "show", f"{base_sha}:{old_path}"],
            capture_output=True,
            text=True,
        )
        after_proc = subprocess.run(
            ["git", "show", f"{head_sha}:{rel_path}"],
            capture_output=True,
            text=True,
        )
        before_col = None
        if before_proc.returncode == 0 and before_proc.stdout.strip():
            raw_b = yaml.safe_load(before_proc.stdout)
            if raw_b:
                before_col = RuleCollection.model_validate(raw_b)
        if after_proc.returncode == 0 and after_proc.stdout.strip():
            raw_a = yaml.safe_load(after_proc.stdout)
            if raw_a:
                after_col = RuleCollection.model_validate(raw_a)
                r_role, r_reasons, _ = evaluate_collection_change(before_col, after_col)
                _bump(r_role)
                reasons.extend(r_reasons)

    reviews: list[dict] = []
    if reviews_json and Path(reviews_json).exists():
        loaded = json.loads(Path(reviews_json).read_text(encoding="utf-8"))
        if isinstance(loaded, list):
            reviews = loaded

    eval_res = evaluate_pr_reviews(highest_role, reviews, proposer_login, governance)
    label = (
        "approval:manager"
        if highest_role == "manager"
        else "approval:peer"
        if highest_role == "peer"
        else "approval:auto-merge"
    )
    output = {
        "required_role": highest_role,
        "approval_label": label,
        "reasons": reasons,
        "review_state": eval_res["state"],
        "satisfied": eval_res["satisfied"],
        "description": eval_res["description"],
        "approvers": eval_res["approvers"],
        "auto_merge_direct_edits": bool(governance.get("auto_merge_direct_edits", True)),
        "solo_testing_mode": governance.get("solo_testing_mode", {}),
    }
    click.echo(json.dumps(output, indent=2))


@cli.command("build-site")
@click.option("--detections-dir", default=None, help="Path to detections directory.")
@click.option("--output-dir", default="docs", help="Output folder for static GitHub Pages interactive demo.")
@click.option("--repo", default=DEFAULT_GITHUB_REPO, help="GitHub owner/repo for zero-token PR URLs.")
def build_site_cmd(detections_dir: str | None, output_dir: str, repo: str) -> None:
    """Build a 100% static interactive LODE web app for GitHub Pages or offline repo browsing."""
    store = DetectionStore(detections_dir)

    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    data_dir = out_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    bundle = {
        "github_repo": repo,
        "taxonomies": store.load_taxonomies(),
        "governance": store.load_governance(),
        "columns": [{"key": k, "label": label} for k, label in EXPORTABLE_COLUMNS],
        "collections": [c.model_dump(mode="json") for c in store.list_collections()],
        "proposals": [],
        "lint_rules": default_registry.list_rules(repo_slug=repo),
    }

    bundle_json = json.dumps(bundle, indent=2)
    (data_dir / "bundle.json").write_text(bundle_json, encoding="utf-8")
    (data_dir / "catalog.csv").write_text(
        export_joined_rules_csv(store.list_joined_rules()),
        encoding="utf-8",
    )
    (out_path / ".nojekyll").write_text("", encoding="utf-8")

    web_src = Path(__file__).resolve().parent / "web"
    shutil.copyfile(web_src / "styles.css", out_path / "styles.css")
    shutil.copyfile(web_src / "app.js", out_path / "app.js")

    index_html = (web_src / "index.html").read_text(encoding="utf-8")
    index_html = index_html.replace('href="/static/styles.css"', 'href="./styles.css"')
    index_html = index_html.replace('src="/static/app.js"', 'src="./app.js"')
    inline_script = f"<script>window.__LODE_STATIC_BUNDLE__ = {json.dumps(bundle)};</script>"
    index_html = index_html.replace("<!-- __LODE_INLINE_BUNDLE_SLOT__ -->", inline_script)
    (out_path / "index.html").write_text(index_html, encoding="utf-8")

    click.echo(f"Built standalone interactive LODE site in {out_path} (repo={repo}).")


@cli.command("export")
@click.option("--detections-dir", default=None, help="Path to detections directory.")
@click.option("--format", "fmt", type=click.Choice(["csv", "json"]), default="json")
@click.option("--query", "q", default=None, help="Free-text filter query.")
@click.option("--columns", default=None, help="Comma-separated list of columns to export.")
@click.option("--output", "-o", default=None, help="Output file path (defaults to stdout).")
def export_cmd(
    detections_dir: str | None,
    fmt: str,
    q: str | None,
    columns: str | None,
    output: str | None,
) -> None:
    """Export flat joined rule+collection metadata as CSV or JSON."""
    store = DetectionStore(detections_dir)
    records = search_joined_rules(store.list_joined_rules(), q=q)
    col_list = [c.strip() for c in columns.split(",") if c.strip()] if columns else None
    rendered = (
        export_joined_rules_csv(records, col_list)
        if fmt == "csv"
        else export_joined_rules_json(records, col_list)
    )
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
        click.echo(f"Exported {len(records)} joined rule(s) to {output}")
    else:
        click.echo(rendered)


@cli.command("run")
@click.argument("rule_id")
@click.option("--detections-dir", default=None, help="Path to detections directory.")
@click.option("--target-backend", default=None, help="Target SIEM override for Sigma conversion.")
def run_cmd(rule_id: str, detections_dir: str | None, target_backend: str | None) -> None:
    """Execute a rule (converting Sigma if needed), normalize to OCSF, and run its result-mode handler."""
    store = DetectionStore(detections_dir)
    joined = next((r for r in store.list_joined_rules() if r.rule_id == rule_id), None)
    if joined is None:
        click.echo(f"Rule '{rule_id}' not found.", err=True)
        sys.exit(1)
    result = ExecutionPipelineRunner().execute_rule(joined, target_backend_override=target_backend)
    click.echo(json.dumps(result, indent=2))


@cli.command("serve")
@click.option("--host", default="0.0.0.0")
@click.option("--port", default=8000, type=int)
def serve_cmd(host: str, port: int) -> None:
    """Start the LODE FastAPI server and Web UI."""
    uvicorn.run("lode.api:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    cli()
