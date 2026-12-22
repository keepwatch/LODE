"""Core metadata, joined rule view, pending GitHub review item, and OCSF finding models for LODE."""

from __future__ import annotations

from typing import Any, Literal
import uuid
from pydantic import BaseModel, Field


ACTIVE_RUNNING_MODES = {"alert", "correlate", "context", "forensic"}


class DetectionRule(BaseModel):
    """Rule-specific detection metadata and backend query logic (identified by a GUID)."""

    rule_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    suffix: str = ""
    rule_type: str
    data_source: str
    result_mode: str = "test"
    priority_override: str | None = None
    query: str = ""
    released: bool = False
    has_run_active: bool = False
    extensions: dict[str, Any] = Field(default_factory=dict)


class RuleCollection(BaseModel):
    """Collection-level detection metadata shared across one or more platform rules."""

    collection_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    title: str
    description: str = ""
    analyst_instructions: str = ""
    cron_pattern: str = "0 * * * *"
    start_time: str = "-75m"
    end_time: str = "-15m"
    category: str
    techniques: list[str] = Field(default_factory=list)
    priority: str = "Medium"
    extensions: dict[str, Any] = Field(default_factory=dict)
    rules: list[DetectionRule] = Field(default_factory=list)


class JoinedRuleRecord(BaseModel):
    """Flat, denormalized representation joining collection-level metadata onto each rule."""

    rule_id: str
    collection_id: str
    title: str
    suffix: str
    computed_alert_name: str
    rule_type: str
    data_source: str
    result_mode: str
    effective_priority: str
    collection_priority: str
    priority_override: str | None = None
    category: str
    techniques: list[str] = Field(default_factory=list)
    cron_pattern: str
    start_time: str
    end_time: str
    description: str
    analyst_instructions: str
    query: str
    released: bool = True
    has_run_active: bool = False
    collection_extensions: dict[str, Any] = Field(default_factory=dict)
    rule_extensions: dict[str, Any] = Field(default_factory=dict)


def join_rule_with_collection(collection: RuleCollection, rule: DetectionRule) -> JoinedRuleRecord:
    """Produce a flat JoinedRuleRecord by merging collection metadata into a rule."""
    clean_suffix = rule.suffix.strip()
    computed_name = f"{collection.title} - {clean_suffix}" if clean_suffix else collection.title
    effective_priority = rule.priority_override or collection.priority
    return JoinedRuleRecord(
        rule_id=rule.rule_id,
        collection_id=collection.collection_id,
        title=collection.title,
        suffix=rule.suffix,
        computed_alert_name=computed_name,
        rule_type=rule.rule_type,
        data_source=rule.data_source,
        result_mode=rule.result_mode,
        effective_priority=effective_priority,
        collection_priority=collection.priority,
        priority_override=rule.priority_override,
        category=collection.category,
        techniques=list(collection.techniques),
        cron_pattern=collection.cron_pattern,
        start_time=collection.start_time,
        end_time=collection.end_time,
        description=collection.description,
        analyst_instructions=collection.analyst_instructions,
        query=rule.query,
        released=rule.released,
        has_run_active=rule.has_run_active,
        collection_extensions=dict(collection.extensions),
        rule_extensions=dict(rule.extensions),
    )


class LintIssue(BaseModel):
    """Single lint diagnostic emitted by an extensible LintRule."""

    rule_code: str
    severity: Literal["error", "warning"]
    field: str
    message: str
    target_id: str | None = None


class LintReport(BaseModel):
    """Aggregated lint report for a collection or proposed rule change."""

    valid: bool
    error_count: int
    warning_count: int
    issues: list[LintIssue] = Field(default_factory=list)


class ApprovalProposal(BaseModel):
    """Lightweight pending review queue entry pointing reviewers to the GitHub Pull Request."""

    proposal_id: str
    collection_id: str
    rule_id: str
    action_summary: str
    required_role: Literal["manager", "peer"]
    trigger_reasons: list[str] = Field(default_factory=list)
    submitted_by: str = "alex.chen@secops.local"
    created_at: str
    status: Literal["pending", "approved", "rejected"] = "pending"
    github_pr_url: str = ""
    github_proposal_url: str = ""
    after_collection: RuleCollection


class OCSFDetectionFinding(BaseModel):
    """Standardized OCSF v1.1 Detection Finding (class_uid: 2004) output record."""

    class_uid: int = 2004
    class_name: str = "Detection Finding"
    category_uid: int = 2
    category_name: str = "Findings"
    severity_id: int
    severity: str
    time: str
    finding_info: dict[str, Any]
    evidences: list[dict[str, Any]] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    unmapped: dict[str, Any] = Field(default_factory=dict)
