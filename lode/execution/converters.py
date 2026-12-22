"""Extensible Sigma-to-SIEM query converter registry.

New target platforms can be added by decorating a function with `@register_sigma_target("PlatformName")`.
"""

from __future__ import annotations

from typing import Any, Callable
import yaml


SigmaCompilerFn = Callable[[dict[str, Any]], str]
SIGMA_TARGETS: dict[str, SigmaCompilerFn] = {}


def register_sigma_target(backend_name: str) -> Callable[[SigmaCompilerFn], SigmaCompilerFn]:
    def decorator(fn: SigmaCompilerFn) -> SigmaCompilerFn:
        SIGMA_TARGETS[backend_name] = fn
        return fn

    return decorator


def _extract_clauses(selection_block: dict[str, Any]) -> list[tuple[str, str, list[str]]]:
    """Parse Sigma field|modifier entries into (field, operator, values_list)."""
    clauses: list[tuple[str, str, list[str]]] = []
    for raw_key, raw_val in selection_block.items():
        parts = raw_key.split("|")
        field = parts[0]
        modifier = parts[1] if len(parts) > 1 else "eq"
        vals = [str(v) for v in raw_val] if isinstance(raw_val, list) else [str(raw_val)]
        clauses.append((field, modifier, vals))
    return clauses


@register_sigma_target("Splunk")
def compile_sigma_to_splunk(sigma: dict[str, Any]) -> str:
    logsource = sigma.get("logsource", {})
    index_hint = f'index={logsource.get("product", "main")}_{logsource.get("service") or logsource.get("category", "events")}'
    detection = sigma.get("detection", {})
    group_exprs: list[str] = []
    for key, block in detection.items():
        if key == "condition" or not isinstance(block, dict):
            continue
        sub: list[str] = []
        for field, mod, vals in _extract_clauses(block):
            if mod == "contains":
                or_terms = " OR ".join(f'{field}="*{v}*"' for v in vals)
            elif mod == "endswith":
                or_terms = " OR ".join(f'{field}="*{v}"' for v in vals)
            elif mod == "startswith":
                or_terms = " OR ".join(f'{field}="{v}*"' for v in vals)
            else:
                or_terms = " OR ".join(f'{field}="{v}"' for v in vals)
            sub.append(f"({or_terms})" if len(vals) > 1 else or_terms)
        if sub:
            group_exprs.append("(" + " AND ".join(sub) + ")")
    where_clause = " AND ".join(group_exprs) if group_exprs else "*"
    return f"{index_hint} {where_clause} | table _time, Computer, User, Image, CommandLine"


@register_sigma_target("XSIAM")
def compile_sigma_to_xsiam(sigma: dict[str, Any]) -> str:
    detection = sigma.get("detection", {})
    filters: list[str] = []
    for key, block in detection.items():
        if key == "condition" or not isinstance(block, dict):
            continue
        for field, mod, vals in _extract_clauses(block):
            if mod in {"contains", "endswith", "startswith"}:
                joined = "|".join(v.replace("\\", "\\\\") for v in vals)
                filters.append(f'{field} ~= "(?i){joined}"')
            else:
                quoted = ", ".join(f'"{v}"' for v in vals)
                filters.append(f"{field} in ({quoted})")
    filter_stage = " and ".join(filters) if filters else "true"
    return f"dataset = xdr_data\n| filter {filter_stage}\n| fields _time, agent_hostname, actor_primary_username, action_process_image_path, action_process_image_command_line"


@register_sigma_target("Sentinel")
def compile_sigma_to_sentinel(sigma: dict[str, Any]) -> str:
    logsource = sigma.get("logsource", {})
    table = "DeviceProcessEvents" if logsource.get("category") == "process_creation" else "SecurityEvent"
    detection = sigma.get("detection", {})
    predicates: list[str] = []
    for key, block in detection.items():
        if key == "condition" or not isinstance(block, dict):
            continue
        for field, mod, vals in _extract_clauses(block):
            quoted = ", ".join(f'"{v}"' for v in vals)
            if mod == "contains":
                predicates.append(f"{field} has_any ({quoted})")
            elif mod == "endswith":
                predicates.append("(" + " or ".join(f'{field} endswith "{v}"' for v in vals) + ")")
            else:
                predicates.append(f"{field} in~ ({quoted})")
    where_body = "\n| where ".join(predicates) if predicates else "true"
    return f"{table}\n| where {where_body}\n| project TimeGenerated, DeviceName, AccountName, FolderPath, ProcessCommandLine"


@register_sigma_target("Elastic")
def compile_sigma_to_elastic(sigma: dict[str, Any]) -> str:
    logsource = sigma.get("logsource", {})
    idx = f"logs-{logsource.get('product', 'endpoint')}*"
    detection = sigma.get("detection", {})
    clauses: list[str] = []
    for key, block in detection.items():
        if key == "condition" or not isinstance(block, dict):
            continue
        for field, _mod, vals in _extract_clauses(block):
            clauses.append("(" + " OR ".join(f'{field} LIKE "*{v}*"' for v in vals) + ")")
    where_str = " AND ".join(clauses) if clauses else "TRUE"
    return f"FROM {idx}\n| WHERE {where_str}\n| KEEP @timestamp, host.name, user.name, process.executable, process.command_line"


def convert_sigma_query(sigma_yaml: str, target_backend: str = "Splunk") -> str:
    """Convert a Sigma YAML rule string into the target destination SIEM query syntax."""
    if target_backend not in SIGMA_TARGETS:
        raise ValueError(
            f"No Sigma target converter registered for '{target_backend}'. Available: {sorted(SIGMA_TARGETS)}"
        )
    parsed = yaml.safe_load(sigma_yaml)
    if not isinstance(parsed, dict):
        raise ValueError("Invalid Sigma YAML payload.")
    return SIGMA_TARGETS[target_backend](parsed)
