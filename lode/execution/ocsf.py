"""Per-backend field unification mapping raw SIEM rows into OCSF v1.1 Detection Findings (class_uid: 2004).

New backend field mappers can be added via `@register_ocsf_mapper("BackendName")` or by declaring
a field-mapping dictionary in `BACKEND_FIELD_MAPS`.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable
import uuid

from lode.models import JoinedRuleRecord, OCSFDetectionFinding


PRIORITY_TO_OCSF_SEVERITY: dict[str, tuple[int, str]] = {
    "Low": (2, "Low"),
    "Medium": (3, "Medium"),
    "High": (4, "High"),
    "Critical": (5, "Critical"),
}

# Declarative per-backend field extraction maps -> unified canonical evidence attributes
BACKEND_FIELD_MAPS: dict[str, dict[str, list[str]]] = {
    "Splunk": {
        "time": ["_time", "first_seen"],
        "hostname": ["Computer", "ComputerName", "host", "dest"],
        "username": ["SourceUser", "Account_Name", "user", "actor.alternateId"],
        "src_ip": ["src_ip", "sourceIPAddress", "client.ipAddress"],
        "process_path": ["SourceImage", "Image", "New_Process_Name"],
        "command_line": ["CommandLine"],
    },
    "XSIAM": {
        "time": ["_time"],
        "hostname": ["agent_hostname"],
        "username": ["actor_primary_username"],
        "src_ip": ["agent_ip_addresses", "action_local_ip"],
        "process_path": ["action_process_image_path", "action_process_image_name"],
        "command_line": ["action_process_image_command_line"],
    },
    "Sentinel": {
        "time": ["TimeGenerated"],
        "hostname": ["DeviceName", "Computer"],
        "username": ["InitiatedByUser", "AccountName", "UserPrincipalName"],
        "src_ip": ["IpAddress", "RemoteIP"],
        "process_path": ["FolderPath", "InitiatingProcessFileName"],
        "command_line": ["ProcessCommandLine", "CommandLine"],
    },
    "Elastic": {
        "time": ["@timestamp"],
        "hostname": ["host.name"],
        "username": ["user.name"],
        "src_ip": ["source.ip"],
        "process_path": ["process.executable"],
        "command_line": ["process.command_line", "url.original"],
    },
}

OCSFMapperFn = Callable[[JoinedRuleRecord, dict[str, Any]], OCSFDetectionFinding]
OCSF_MAPPERS: dict[str, OCSFMapperFn] = {}


def register_ocsf_mapper(backend_name: str) -> Callable[[OCSFMapperFn], OCSFMapperFn]:
    def decorator(fn: OCSFMapperFn) -> OCSFMapperFn:
        OCSF_MAPPERS[backend_name] = fn
        return fn

    return decorator


def _pick_first(raw: dict[str, Any], candidates: list[str]) -> tuple[Any, str | None]:
    for key in candidates:
        if key in raw and raw[key] not in (None, ""):
            return raw[key], key
    return None, None


def normalize_event_with_field_map(
    backend_name: str,
    rule: JoinedRuleRecord,
    raw_event: dict[str, Any],
) -> OCSFDetectionFinding:
    """Generic per-backend field unification into OCSF Detection Finding (class_uid 2004)."""
    fmap = BACKEND_FIELD_MAPS.get(backend_name, {})
    used_keys: set[str] = set()

    extracted: dict[str, Any] = {}
    for canonical_key, vendor_candidates in fmap.items():
        val, matched_key = _pick_first(raw_event, vendor_candidates)
        if matched_key:
            used_keys.add(matched_key)
            extracted[canonical_key] = val

    sev_id, sev_label = PRIORITY_TO_OCSF_SEVERITY.get(rule.effective_priority, (3, "Medium"))
    event_time = str(extracted.get("time") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))

    attacks = [
        {
            "tactic": {"name": rule.category},
            "technique": {"name": tech},
        }
        for tech in rule.techniques
    ]

    evidence: dict[str, Any] = {}
    if "hostname" in extracted:
        evidence["device"] = {"hostname": extracted["hostname"]}
    if "username" in extracted:
        evidence["actor"] = {"user": {"name": extracted["username"]}}
    if "src_ip" in extracted:
        evidence["src_endpoint"] = {"ip": extracted["src_ip"]}
    if "process_path" in extracted or "command_line" in extracted:
        evidence["process"] = {
            "file": {"path": extracted.get("process_path")},
            "cmd_line": extracted.get("command_line"),
        }

    unmapped = {k: v for k, v in raw_event.items() if k not in used_keys}

    return OCSFDetectionFinding(
        severity_id=sev_id,
        severity=sev_label,
        time=event_time,
        finding_info={
            "uid": f"ocsf-finding-{uuid.uuid4().hex[:10]}",
            "title": rule.computed_alert_name,
            "desc": rule.description,
            "analytic": {
                "uid": rule.rule_id,
                "name": rule.computed_alert_name,
                "type": "Rule",
                "category": rule.category,
            },
            "attacks": attacks,
        },
        evidences=[evidence] if evidence else [],
        metadata={
            "version": "1.1.0",
            "product": {
                "name": "LODE",
                "feature": {"name": backend_name},
            },
            "lode": {
                "collection_id": rule.collection_id,
                "rule_id": rule.rule_id,
                "rule_type": rule.rule_type,
                "data_source": rule.data_source,
                "result_mode": rule.result_mode,
                "effective_priority": rule.effective_priority,
                "analyst_instructions": rule.analyst_instructions,
            },
        },
        unmapped=unmapped,
    )


for _backend in ("Splunk", "XSIAM", "Sentinel", "Elastic"):
    register_ocsf_mapper(_backend)(
        lambda rule, raw, b=_backend: normalize_event_with_field_map(b, rule, raw)
    )


def unify_to_ocsf(
    backend_name: str,
    rule: JoinedRuleRecord,
    raw_events: list[dict[str, Any]],
) -> list[OCSFDetectionFinding]:
    """Normalize a batch of raw backend events into standardized OCSF findings."""
    mapper = OCSF_MAPPERS.get(backend_name)
    if mapper is None:
        return [normalize_event_with_field_map(backend_name, rule, ev) for ev in raw_events]
    return [mapper(rule, ev) for ev in raw_events]
