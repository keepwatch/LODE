"""Extensible Result-Mode output handler placeholder scripts.

Each handler receives standardized OCSF Detection Findings and the joined LODE rule record,
enriches mode-specific fields, and emits the integration payload for SOAR / Case Management.
New result-mode handlers or downstream SOAR integrations can be registered via `@register_mode_handler`.
"""

from __future__ import annotations

from typing import Any, Callable

from lode.models import JoinedRuleRecord, OCSFDetectionFinding


ModeHandlerFn = Callable[[JoinedRuleRecord, list[OCSFDetectionFinding]], dict[str, Any]]
RESULT_MODE_HANDLERS: dict[str, ModeHandlerFn] = {}


def register_mode_handler(mode_name: str) -> Callable[[ModeHandlerFn], ModeHandlerFn]:
    def decorator(fn: ModeHandlerFn) -> ModeHandlerFn:
        RESULT_MODE_HANDLERS[mode_name] = fn
        return fn

    return decorator


PRIORITY_SLA_MINUTES = {
    "Critical": 30,
    "High": 240,
    "Medium": 1440,
    "Low": 7200,
}


@register_mode_handler("alert")
def handle_alert_mode(rule: JoinedRuleRecord, findings: list[OCSFDetectionFinding]) -> dict[str, Any]:
    """Placeholder SOAR Case Creation integration for `alert` mode."""
    return {
        "handler": "soar_case_incident_creator",
        "result_mode": "alert",
        "soar_action": "CREATE_INCIDENT",
        "notify_soc_triage": True,
        "case_payload": {
            "case_title": rule.computed_alert_name,
            "priority": rule.effective_priority,
            "sla_minutes": PRIORITY_SLA_MINUTES.get(rule.effective_priority, 1440),
            "tactic_category": rule.category,
            "mitre_techniques": rule.techniques,
            "data_source": rule.data_source,
            "analyst_runbook_markdown": rule.analyst_instructions,
            "ocsf_finding_count": len(findings),
            "ocsf_findings": [f.model_dump(mode="json") for f in findings],
        },
    }


@register_mode_handler("correlate")
def handle_correlate_mode(rule: JoinedRuleRecord, findings: list[OCSFDetectionFinding]) -> dict[str, Any]:
    """Placeholder SOAR / Risk Ledger correlation signal emitter for `correlate` mode."""
    risk_score_map = {"Critical": 80, "High": 50, "Medium": 25, "Low": 10}
    return {
        "handler": "soar_risk_correlation_emitter",
        "result_mode": "correlate",
        "soar_action": "APPEND_RISK_SIGNAL",
        "notify_soc_triage": False,
        "correlation_payload": {
            "signal_name": rule.computed_alert_name,
            "risk_score_delta": risk_score_map.get(rule.effective_priority, 25),
            "correlation_bucket_ttl_hours": 24,
            "techniques": rule.techniques,
            "ocsf_findings": [f.model_dump(mode="json") for f in findings],
        },
    }


@register_mode_handler("context")
def handle_context_mode(rule: JoinedRuleRecord, findings: list[OCSFDetectionFinding]) -> dict[str, Any]:
    """Placeholder SOAR entity context enrichment handler for `context` mode."""
    return {
        "handler": "soar_entity_context_enricher",
        "result_mode": "context",
        "soar_action": "ATTACH_ENTITY_TIMELINE_NOTE",
        "notify_soc_triage": False,
        "context_payload": {
            "context_tag": f"LODE:{rule.collection_id}:{rule.rule_id}",
            "context_label": rule.computed_alert_name,
            "retention_hours": 72,
            "ocsf_findings": [f.model_dump(mode="json") for f in findings],
        },
    }


@register_mode_handler("forensic")
def handle_forensic_mode(rule: JoinedRuleRecord, findings: list[OCSFDetectionFinding]) -> dict[str, Any]:
    """Placeholder forensic evidence preservation handler for `forensic` mode."""
    return {
        "handler": "forensic_cold_storage_archiver",
        "result_mode": "forensic",
        "soar_action": "ARCHIVE_FORENSIC_ARTIFACT",
        "notify_soc_triage": False,
        "forensic_payload": {
            "vault_stream": "secops-forensic-ocsf-v1",
            "retention_days": 365,
            "preserve_unmapped_raw": True,
            "rule_reference": rule.rule_id,
            "ocsf_findings": [f.model_dump(mode="json") for f in findings],
        },
    }


@register_mode_handler("test")
def handle_test_mode(rule: JoinedRuleRecord, findings: list[OCSFDetectionFinding]) -> dict[str, Any]:
    """Placeholder QA tuning sink for `test` mode (suppresses production SOAR cases)."""
    return {
        "handler": "qa_shadow_tuning_sink",
        "result_mode": "test",
        "soar_action": "SUPPRESS_CASE_LOG_TELEMETRY",
        "notify_soc_triage": False,
        "qa_payload": {
            "would_have_created_alert": rule.computed_alert_name,
            "candidate_priority": rule.effective_priority,
            "hit_count": len(findings),
            "ocsf_preview": [f.model_dump(mode="json") for f in findings],
        },
    }


def dispatch_result_mode(
    rule: JoinedRuleRecord,
    findings: list[OCSFDetectionFinding],
) -> dict[str, Any]:
    if rule.result_mode == "disabled":
        return {
            "handler": "noop_disabled",
            "result_mode": "disabled",
            "soar_action": "SKIPPED_INACTIVE_RULE",
            "notify_soc_triage": False,
        }
    handler = RESULT_MODE_HANDLERS.get(rule.result_mode)
    if handler is None:
        raise ValueError(
            f"No output handler script registered for result_mode='{rule.result_mode}'. "
            f"Registered modes: {sorted(RESULT_MODE_HANDLERS)}"
        )
    return handler(rule, findings)
