"""End-to-end scheduled rule execution pipeline orchestrator."""

from __future__ import annotations

from typing import Any

from lode.execution.backends import get_backend_connector
from lode.execution.converters import convert_sigma_query
from lode.execution.handlers import dispatch_result_mode
from lode.execution.ocsf import unify_to_ocsf
from lode.models import JoinedRuleRecord


class ExecutionPipelineRunner:
    """Converts Sigma rules (when applicable), dispatches SIEM searches, verifies job return,
    unifies raw fields to OCSF v1.1, and runs the result_mode SOAR handler script.
    """

    def execute_rule(self, rule: JoinedRuleRecord, target_backend_override: str | None = None) -> dict[str, Any]:
        if rule.result_mode == "disabled":
            return {
                "rule_id": rule.rule_id,
                "collection_id": rule.collection_id,
                "computed_alert_name": rule.computed_alert_name,
                "skipped": True,
                "reason": "Rule result_mode is 'disabled' (inactive).",
            }

        if rule.rule_type == "Sigma":
            destination_backend = (
                target_backend_override
                or rule.rule_extensions.get("target_backend")
                or "Splunk"
            )
            compiled_query = convert_sigma_query(rule.query, target_backend=str(destination_backend))
            converted_from_sigma = True
        else:
            destination_backend = rule.rule_type
            compiled_query = rule.query.strip()
            converted_from_sigma = False

        connector = get_backend_connector(str(destination_backend))
        job_result = connector.execute_search(
            rule=rule,
            compiled_query=compiled_query,
            start_time=rule.start_time,
            end_time=rule.end_time,
        )
        job_healthy, health_detail = connector.verify_job_return(job_result)
        if not job_healthy:
            return {
                "rule_id": rule.rule_id,
                "collection_id": rule.collection_id,
                "destination_backend": destination_backend,
                "job_healthy": False,
                "job_health_detail": health_detail,
            }

        ocsf_findings = unify_to_ocsf(str(destination_backend), rule, job_result.raw_events)
        handler_output = dispatch_result_mode(rule, ocsf_findings)

        return {
            "rule_id": rule.rule_id,
            "collection_id": rule.collection_id,
            "computed_alert_name": rule.computed_alert_name,
            "skipped": False,
            "converted_from_sigma": converted_from_sigma,
            "destination_backend": destination_backend,
            "schedule": {
                "cron_pattern": rule.cron_pattern,
                "start_time": rule.start_time,
                "end_time": rule.end_time,
            },
            "compiled_query": compiled_query,
            "job": {
                "job_id": job_result.job_id,
                "status": job_result.status,
                "duration_ms": job_result.duration_ms,
                "healthy": job_healthy,
                "detail": health_detail,
                "raw_events": job_result.raw_events,
            },
            "ocsf_findings": [f.model_dump(mode="json") for f in ocsf_findings],
            "mode_handler_result": handler_output,
        }
