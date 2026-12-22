"""FastAPI REST API for LODE detection search, pre-CI linting, GitHub PR review queue, export, and OCSF execution."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from lode.approvals import (
    DEFAULT_GITHUB_REPO,
    build_github_proposal_urls,
    build_governance_proposal_url,
    build_taxonomy_proposal_url,
    create_proposal,
    evaluate_collection_change,
    finalize_rule_lifecycle_flags,
)
from lode.execution.backends import BACKEND_REGISTRY
from lode.execution.converters import SIGMA_TARGETS
from lode.execution.handlers import RESULT_MODE_HANDLERS
from lode.execution.runner import ExecutionPipelineRunner
from lode.linting import LintContext, default_registry
from lode.models import RuleCollection
from lode.search_export import (
    EXPORTABLE_COLUMNS,
    VALID_COLUMN_KEYS,
    export_joined_rules_csv,
    export_joined_rules_json,
    project_joined_columns,
    search_joined_rules,
)
from lode.store import DetectionStore


class SaveCollectionRequest(BaseModel):
    collection: RuleCollection
    submitted_by: str = "alex.chen@secops.local"
    repo_slug: str = DEFAULT_GITHUB_REPO


class GithubUrlPreviewRequest(BaseModel):
    collection: RuleCollection
    repo_slug: str = DEFAULT_GITHUB_REPO


class UpdateTaxonomiesRequest(BaseModel):
    taxonomies: dict[str, list[dict[str, Any]]]


class UpdateGovernanceRequest(BaseModel):
    governance: dict[str, Any]


class ExportRequest(BaseModel):
    format: Literal["csv", "json"] = "csv"
    scope: Literal["all", "filtered"] = "filtered"
    q: str | None = None
    field_filters: dict[str, str] = Field(default_factory=dict)
    rule_ids: list[str] | None = None
    columns: list[str] | None = None


class ExecuteRuleRequest(BaseModel):
    target_backend: str | None = None


def create_app(detections_dir: Path | str | None = None) -> FastAPI:
    store = DetectionStore(detections_dir)
    runner = ExecutionPipelineRunner()

    app = FastAPI(
        title="LODE — Library of Detection Engineering API",
        version="0.2.0",
        description="Centralized multi-SIEM detection metadata, extensible pre-CI syntax linting, live GitHub PR review queue & URL builder, joined search/export, and OCSF execution pipeline.",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.store = store

    def _build_lint_context() -> LintContext:
        return LintContext(
            approved_taxonomies=store.approved_values(),
            raw_taxonomies=store.load_taxonomies(),
            existing_collections=store.list_collections(),
        )

    @app.get("/api/health")
    def get_health() -> dict[str, Any]:
        collections = store.list_collections()
        joined = store.list_joined_rules()
        pending = store.list_proposals(status="pending")
        return {
            "status": "ok",
            "github_repo": DEFAULT_GITHUB_REPO,
            "collections_count": len(collections),
            "rules_count": len(joined),
            "pending_reviews_count": len(pending),
            "registered_lint_rules": len(default_registry.list_rules(repo_slug=DEFAULT_GITHUB_REPO)),
            "registered_backends": sorted(BACKEND_REGISTRY.keys()),
            "sigma_targets": sorted(SIGMA_TARGETS.keys()),
            "result_mode_handlers": sorted(RESULT_MODE_HANDLERS.keys()),
        }

    @app.get("/api/taxonomies")
    def get_taxonomies() -> dict[str, Any]:
        return {
            "taxonomies": store.load_taxonomies(),
            "governance": store.load_governance(),
            "columns": [{"key": k, "label": label} for k, label in EXPORTABLE_COLUMNS],
            "github_repo": DEFAULT_GITHUB_REPO,
        }

    @app.put("/api/taxonomies")
    def update_taxonomies(req: UpdateTaxonomiesRequest) -> dict[str, Any]:
        store.save_taxonomies(req.taxonomies)
        return {
            "status": "saved",
            "taxonomies": store.load_taxonomies(),
            "proposal_urls": {
                section: build_taxonomy_proposal_url(section, items, repo_slug=DEFAULT_GITHUB_REPO)
                for section, items in req.taxonomies.items()
                if isinstance(items, list)
            },
        }

    @app.get("/api/governance")
    def get_governance() -> dict[str, Any]:
        gov = store.load_governance()
        return {
            "governance": gov,
            "github_repo": DEFAULT_GITHUB_REPO,
            "proposal": build_governance_proposal_url(gov, repo_slug=DEFAULT_GITHUB_REPO),
        }

    @app.put("/api/governance")
    def update_governance(req: UpdateGovernanceRequest) -> dict[str, Any]:
        store.save_governance(req.governance)
        gov = store.load_governance()
        return {
            "status": "saved",
            "governance": gov,
            "proposal": build_governance_proposal_url(gov, repo_slug=DEFAULT_GITHUB_REPO),
        }

    @app.get("/api/lint/rules")
    def list_lint_rules(repo: str = Query(default=DEFAULT_GITHUB_REPO)) -> dict[str, Any]:
        return {"rules": default_registry.list_rules(repo_slug=repo)}

    @app.post("/api/lint")
    def lint_collection_endpoint(collection: RuleCollection) -> dict[str, Any]:
        report = default_registry.lint_collection(collection, _build_lint_context())
        return report.model_dump(mode="json")

    @app.post("/api/github-url")
    def build_github_url_endpoint(req: GithubUrlPreviewRequest) -> dict[str, Any]:
        ctx = _build_lint_context()
        lint_report = default_registry.lint_collection(req.collection, ctx)
        if not lint_report.valid:
            raise HTTPException(
                status_code=400,
                detail={
                    "message": "Pre-CI syntax lint failed with blocking errors.",
                    "lint_report": lint_report.model_dump(mode="json"),
                },
            )
        existing = store.get_collection(req.collection.collection_id)
        existing_file = store._find_collection_file(req.collection.collection_id)
        rel_path = f"detections/collections/{existing_file.name}" if existing_file else None
        urls = build_github_proposal_urls(
            existing_collection=existing,
            proposed_collection=req.collection,
            repo_slug=req.repo_slug,
            existing_rel_path=rel_path,
        )
        return {
            "lint_report": lint_report.model_dump(mode="json"),
            "github": urls,
        }

    @app.get("/api/collections")
    def list_collections() -> dict[str, Any]:
        cols = store.list_collections()
        ctx = _build_lint_context()
        reports = {
            c.collection_id: default_registry.lint_collection(c, ctx).model_dump(mode="json")
            for c in cols
        }
        return {
            "collections": [c.model_dump(mode="json") for c in cols],
            "lint_reports": reports,
        }

    @app.get("/api/collections/{collection_id}")
    def get_collection(collection_id: str) -> dict[str, Any]:
        col = store.get_collection(collection_id)
        if col is None:
            raise HTTPException(status_code=404, detail=f"Collection '{collection_id}' not found.")
        report = default_registry.lint_collection(col, _build_lint_context())
        return {
            "collection": col.model_dump(mode="json"),
            "lint_report": report.model_dump(mode="json"),
        }

    @app.post("/api/collections")
    def save_or_propose_collection(req: SaveCollectionRequest) -> dict[str, Any]:
        ctx = _build_lint_context()
        lint_report = default_registry.lint_collection(req.collection, ctx)
        if not lint_report.valid:
            raise HTTPException(
                status_code=400,
                detail={
                    "message": "Pre-CI syntax lint failed with blocking errors.",
                    "lint_report": lint_report.model_dump(mode="json"),
                },
            )

        existing = store.get_collection(req.collection.collection_id)
        existing_file = store._find_collection_file(req.collection.collection_id)
        rel_path = f"detections/collections/{existing_file.name}" if existing_file else None
        github_urls = build_github_proposal_urls(
            existing_collection=existing,
            proposed_collection=req.collection,
            repo_slug=req.repo_slug,
            existing_rel_path=rel_path,
        )
        required_role, reasons, gated_rule_ids = evaluate_collection_change(existing, req.collection)

        if required_role is not None:
            proposal = create_proposal(
                existing_collection=existing,
                proposed_collection=req.collection,
                required_role=required_role,
                reasons=reasons,
                affected_rule_ids=gated_rule_ids,
                submitted_by=req.submitted_by,
                repo_slug=req.repo_slug,
            )
            store.save_proposal(proposal)
            return {
                "outcome": "queued_for_github_review",
                "required_role": required_role,
                "reasons": reasons,
                "proposal": proposal.model_dump(mode="json"),
                "github": github_urls,
                "lint_report": lint_report.model_dump(mode="json"),
            }

        finalized = finalize_rule_lifecycle_flags(existing, req.collection)
        store.save_collection(finalized)
        return {
            "outcome": "saved_directly",
            "collection": finalized.model_dump(mode="json"),
            "github": github_urls,
            "lint_report": lint_report.model_dump(mode="json"),
        }

    @app.get("/api/rules")
    def search_rules(
        request: Request,
        q: str | None = Query(default=None, description="Free-text search across the entire joined library."),
        columns: str | None = Query(default=None, description="Comma-separated subset of joined columns to return."),
    ) -> dict[str, Any]:
        field_filters: dict[str, str] = {}
        for col_key in VALID_COLUMN_KEYS:
            val = request.query_params.get(col_key)
            if val:
                field_filters[col_key] = val

        all_joined = store.list_joined_rules()
        matched = search_joined_rules(all_joined, q=q, field_filters=field_filters)

        col_list = [c.strip() for c in columns.split(",") if c.strip()] if columns else None
        selected_cols, projected_rows = project_joined_columns(matched, col_list)
        return {
            "total_library_rules": len(all_joined),
            "matched_count": len(projected_rows),
            "columns": selected_cols,
            "rules": projected_rows,
        }

    @app.post("/api/export")
    def export_rules_post(req: ExportRequest) -> Response:
        all_joined = store.list_joined_rules()
        if req.scope == "all":
            target_records = all_joined
        else:
            target_records = search_joined_rules(all_joined, q=req.q, field_filters=req.field_filters)
            if req.rule_ids is not None:
                allowed = set(req.rule_ids)
                target_records = [r for r in target_records if r.rule_id in allowed]

        if req.format == "csv":
            csv_body = export_joined_rules_csv(target_records, req.columns)
            return PlainTextResponse(
                content=csv_body,
                media_type="text/csv",
                headers={"Content-Disposition": 'attachment; filename="lode_detections_export.csv"'},
            )

        json_body = export_joined_rules_json(target_records, req.columns)
        return Response(
            content=json_body,
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="lode_detections_export.json"'},
        )

    @app.get("/api/proposals")
    def list_proposals(status: str | None = Query(default="pending")) -> dict[str, Any]:
        filter_val = None if status in ("", "all", None) else status
        props = store.list_proposals(status=filter_val)
        return {
            "github_pulls_url": f"https://github.com/{DEFAULT_GITHUB_REPO}/pulls",
            "proposals": [p.model_dump(mode="json") for p in props],
        }

    @app.post("/api/execute/{rule_id}")
    def execute_rule_pipeline(rule_id: str, req: ExecuteRuleRequest | None = None) -> dict[str, Any]:
        joined = next((r for r in store.list_joined_rules() if r.rule_id == rule_id), None)
        if joined is None:
            raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found.")
        target_override = req.target_backend if req else None
        return runner.execute_rule(joined, target_backend_override=target_override)

    web_dir = Path(__file__).resolve().parent / "web"
    if web_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(web_dir)), name="static")

        @app.get("/")
        def serve_index() -> FileResponse:
            return FileResponse(str(web_dir / "index.html"))

    return app


app = create_app()
