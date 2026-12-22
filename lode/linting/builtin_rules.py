"""Built-in syntax, taxonomy, cron/window compatibility, and backend query lint rules."""

from __future__ import annotations

import re
import yaml

from lode.linting.registry import LintContext, register_lint_rule
from lode.models import LintIssue, RuleCollection


ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,47}$")
GUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
OFFSET_PATTERN = re.compile(r"^-(?P<amount>\d+(?:\.\d+)?)(?P<unit>[smhdw])(?:@[smhdw])?$", re.IGNORECASE)

UNIT_TO_MINUTES = {
    "s": 1.0 / 60.0,
    "m": 1.0,
    "h": 60.0,
    "d": 1440.0,
    "w": 10080.0,
}


def parse_relative_offset_minutes(expr: str) -> float | None:
    """Parse a relative lookback offset into minutes <= 0 (e.g. '-30m' -> -30.0, 'now' -> 0.0)."""
    cleaned = (expr or "").strip().lower()
    if cleaned in {"now", "0", "0m", "0s"}:
        return 0.0
    match = OFFSET_PATTERN.match(cleaned)
    if not match:
        return None
    amount = float(match.group("amount"))
    unit = match.group("unit").lower()
    return -amount * UNIT_TO_MINUTES[unit]


def _validate_cron_field(token: str, min_val: int, max_val: int) -> list[int] | None:
    """Expand a single 5-field cron token into sorted matching integers, or None if invalid."""
    values: set[int] = set()
    for part in token.split(","):
        part = part.strip()
        if not part:
            return None
        step = 1
        if "/" in part:
            base, step_str = part.split("/", 1)
            if not step_str.isdigit() or int(step_str) <= 0:
                return None
            step = int(step_str)
        else:
            base = part

        if base == "*":
            start, end = min_val, max_val
        elif "-" in base:
            bounds = base.split("-", 1)
            if len(bounds) != 2 or not (bounds[0].isdigit() and bounds[1].isdigit()):
                return None
            start, end = int(bounds[0]), int(bounds[1])
            if start > end or start < min_val or end > max_val:
                return None
        elif base.isdigit():
            val = int(base)
            if val < min_val or val > max_val:
                return None
            start = val
            end = max_val if "/" in part else val
        else:
            return None

        for v in range(start, end + 1, step):
            values.add(v)
    return sorted(values) if values else None


def parse_cron_interval_minutes(cron_expr: str) -> tuple[bool, float | None, str | None]:
    """Validate a 5-field cron expression and estimate the maximum gap in minutes between runs."""
    parts = (cron_expr or "").strip().split()
    if len(parts) != 5:
        return False, None, "Cron pattern must have exactly 5 space-separated fields (minute hour dom month dow)."

    bounds = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]
    names = ["minute", "hour", "day-of-month", "month", "day-of-week"]
    expanded: list[list[int]] = []
    for token, (lo, hi), label in zip(parts, bounds, names):
        vals = _validate_cron_field(token, lo, hi)
        if vals is None:
            return False, None, f"Invalid cron {label} field '{token}' (expected values in {lo}-{hi})."
        expanded.append(vals)

    minutes, hours, doms, _months, dows = expanded
    dom_restricted = len(doms) < 31
    dow_restricted = len(dows) < 7

    # Compute maximum gap between scheduled firing times across a day/week
    if len(hours) == 24 and not dom_restricted and not dow_restricted:
        if len(minutes) == 1:
            return True, 60.0, None
        gaps = [minutes[i + 1] - minutes[i] for i in range(len(minutes) - 1)]
        gaps.append((60 - minutes[-1]) + minutes[0])
        return True, float(max(gaps)), None

    daily_Marks = sorted(h * 60 + m for h in hours for m in minutes)
    if not dom_restricted and not dow_restricted:
        if len(daily_Marks) == 1:
            return True, 1440.0, None
        gaps = [daily_Marks[i + 1] - daily_Marks[i] for i in range(len(daily_Marks) - 1)]
        gaps.append((1440 - daily_Marks[-1]) + daily_Marks[0])
        return True, float(max(gaps)), None

    if dow_restricted and not dom_restricted:
        norm_dows = sorted({0 if d == 7 else d for d in dows})
        if len(norm_dows) == 1:
            return True, 10080.0, None
        day_gaps = [norm_dows[i + 1] - norm_dows[i] for i in range(len(norm_dows) - 1)]
        day_gaps.append((7 - norm_dows[-1]) + norm_dows[0])
        return True, float(max(day_gaps) * 1440), None

    return True, 1440.0 * 31.0, None


@register_lint_rule(
    code="SYNTAX-ID-REQUIRED",
    name="Identifier & Required Metadata Syntax",
    description="Checks collection_id and rule_id GUID format, required title, empty rule list warning, and duplicate rule IDs.",
    details=(
        "Ensures both collection_id and every rule_id are valid UUID/GUID values (generated, non-editable identifiers), "
        "requires a non-empty collection title, prevents duplicate rule GUIDs across the entire library, "
        "and warns when a collection has zero platform rules."
    ),
    default_severity="error",
    scope="collection",
    checked_fields=["collection_id", "title", "rule_id", "rules"],
)
def check_identifiers(collection: RuleCollection, ctx: LintContext) -> list[LintIssue]:
    issues: list[LintIssue] = []
    if not GUID_PATTERN.match(collection.collection_id or ""):
        issues.append(
            LintIssue(
                rule_code="SYNTAX-ID-REQUIRED",
                severity="error",
                field="collection_id",
                target_id=collection.collection_id,
                message=(
                    f"collection_id '{collection.collection_id}' must be a valid GUID/UUID "
                    "(e.g., '11f4a8e0-7c21-4b93-8d52-6a90e3c1b001')."
                ),
            )
        )
    if not (collection.title or "").strip():
        issues.append(
            LintIssue(
                rule_code="SYNTAX-ID-REQUIRED",
                severity="error",
                field="title",
                target_id=collection.collection_id,
                message="Collection Title is required.",
            )
        )

    if len(collection.rules) == 0:
        issues.append(
            LintIssue(
                rule_code="SYNTAX-ID-REQUIRED",
                severity="warning",
                field="rules",
                target_id=collection.collection_id,
                message="Collection currently has no platform rules.",
            )
        )

    other_rule_ids = {
        r.rule_id
        for col in ctx.existing_collections
        if col.collection_id != collection.collection_id
        for r in col.rules
    }
    seen_local: set[str] = set()
    for rule in collection.rules:
        if not GUID_PATTERN.match(rule.rule_id or ""):
            issues.append(
                LintIssue(
                    rule_code="SYNTAX-ID-REQUIRED",
                    severity="error",
                    field="rule_id",
                    target_id=rule.rule_id,
                    message=(
                        f"Rule ID '{rule.rule_id}' must be a valid GUID/UUID "
                        "(e.g., 'd4e81f20-3a9b-4c12-8e71-9b02c4d6e101')."
                    ),
                )
            )
        if rule.rule_id in seen_local or rule.rule_id in other_rule_ids:
            issues.append(
                LintIssue(
                    rule_code="SYNTAX-ID-REQUIRED",
                    severity="error",
                    field="rule_id",
                    target_id=rule.rule_id,
                    message=f"Duplicate rule_id '{rule.rule_id}' detected across the detection library.",
                )
            )
        seen_local.add(rule.rule_id)
    return issues


@register_lint_rule(
    code="SYNTAX-SCHEDULE",
    name="Cron & Relative Lookback Offset Syntax",
    description="Validates 5-field cron syntax and relative lookback offsets (e.g., '-75m', '-15m', 'now').",
    details=(
        "Checks that 'cron_pattern' is a valid 5-field crontab expression and that 'start_time' / 'end_time' "
        "use valid relative lookback offsets (e.g., '-75m', '-15m', '-1h', 'now') with start_time strictly earlier than end_time."
    ),
    default_severity="error",
    scope="schedule",
    checked_fields=["cron_pattern", "start_time", "end_time"],
)
def check_schedule_syntax(collection: RuleCollection, _ctx: LintContext) -> list[LintIssue]:
    issues: list[LintIssue] = []
    valid_cron, _interval, cron_err = parse_cron_interval_minutes(collection.cron_pattern)
    if not valid_cron:
        issues.append(
            LintIssue(
                rule_code="SYNTAX-SCHEDULE",
                severity="error",
                field="cron_pattern",
                target_id=collection.collection_id,
                message=cron_err or "Invalid cron pattern.",
            )
        )

    start_min = parse_relative_offset_minutes(collection.start_time)
    end_min = parse_relative_offset_minutes(collection.end_time)
    if start_min is None:
        issues.append(
            LintIssue(
                rule_code="SYNTAX-SCHEDULE",
                severity="error",
                field="start_time",
                target_id=collection.collection_id,
                message=f"Invalid start_time '{collection.start_time}'. Expected relative offset like '-65m', '-1h', or '-7d'.",
            )
        )
    if end_min is None:
        issues.append(
            LintIssue(
                rule_code="SYNTAX-SCHEDULE",
                severity="error",
                field="end_time",
                target_id=collection.collection_id,
                message=f"Invalid end_time '{collection.end_time}'. Expected 'now' or relative offset like '-5m'.",
            )
        )
    if start_min is not None and end_min is not None and start_min >= end_min:
        issues.append(
            LintIssue(
                rule_code="SYNTAX-SCHEDULE",
                severity="error",
                field="start_time",
                target_id=collection.collection_id,
                message=f"start_time ('{collection.start_time}') must be earlier than end_time ('{collection.end_time}').",
            )
        )
    return issues


@register_lint_rule(
    code="SCHED-WINDOW-MISMATCH",
    name="Cron Interval vs. Lookback Window Compatibility",
    description="Warns when the lookback window (end_time - start_time) is shorter than the cron interval (creating blind spots) or excessively overlaps.",
    details=(
        "Compares the maximum gap between scheduled cron executions against the span between 'start_time' and 'end_time'. "
        "Emits a warning if lookback < cron interval (blind spot) or if lookback exceeds 3x the cron interval (duplicate alert risk). "
        "Default hourly collections use '0 * * * *' with '-75m' to '-15m' to accommodate ingestion delay with zero blind spot."
    ),
    default_severity="warning",
    scope="schedule",
    checked_fields=["cron_pattern", "start_time", "end_time"],
)
def check_cron_window_compatibility(collection: RuleCollection, _ctx: LintContext) -> list[LintIssue]:
    issues: list[LintIssue] = []
    valid_cron, cron_interval, _ = parse_cron_interval_minutes(collection.cron_pattern)
    start_min = parse_relative_offset_minutes(collection.start_time)
    end_min = parse_relative_offset_minutes(collection.end_time)
    if not valid_cron or cron_interval is None or start_min is None or end_min is None or start_min >= end_min:
        return issues

    lookback_span = end_min - start_min
    if lookback_span < cron_interval:
        gap = cron_interval - lookback_span
        issues.append(
            LintIssue(
                rule_code="SCHED-WINDOW-MISMATCH",
                severity="warning",
                field="start_time",
                target_id=collection.collection_id,
                message=(
                    f"Cron '{collection.cron_pattern}' runs every {cron_interval:g}m, but lookback window "
                    f"('{collection.start_time}' to '{collection.end_time}') spans only {lookback_span:g}m — "
                    f"leaving a {gap:g}m detection blind spot each cycle."
                ),
            )
        )
    elif lookback_span > max(cron_interval * 3.0, cron_interval + 60.0):
        issues.append(
            LintIssue(
                rule_code="SCHED-WINDOW-MISMATCH",
                severity="warning",
                field="start_time",
                target_id=collection.collection_id,
                message=(
                    f"Lookback window ('{collection.start_time}' to '{collection.end_time}', {lookback_span:g}m) "
                    f"exceeds 3x the cron interval ({cron_interval:g}m), which may generate duplicate alerts."
                ),
            )
        )
    return issues


@register_lint_rule(
    code="SYNTAX-TAXONOMY",
    name="Field List Validation (taxonomies.yaml)",
    description="Ensures Category, Techniques, Priority, Rule Type, Data Source, and Result Mode match configured values in detections/taxonomies.yaml.",
    details=(
        "Validates collection and rule metadata against detections/taxonomies.yaml, which can be edited directly on GitHub "
        "or proposed from the Field Lists & Settings tab. This keeps ATT&CK tactics, techniques, priorities, backends, "
        "data sources, and result modes consistent across the library."
    ),
    default_severity="error",
    scope="collection",
    checked_fields=["category", "priority", "techniques", "rule_type", "data_source", "result_mode", "priority_override"],
)
def check_approved_taxonomies(collection: RuleCollection, ctx: LintContext) -> list[LintIssue]:
    issues: list[LintIssue] = []
    approved = ctx.approved_taxonomies
    if approved.get("categories") and collection.category not in approved["categories"]:
        issues.append(
            LintIssue(
                rule_code="SYNTAX-TAXONOMY",
                severity="error",
                field="category",
                target_id=collection.collection_id,
                message=f"Category '{collection.category}' is not in the approved categories list.",
            )
        )
    if approved.get("priorities") and collection.priority not in approved["priorities"]:
        issues.append(
            LintIssue(
                rule_code="SYNTAX-TAXONOMY",
                severity="error",
                field="priority",
                target_id=collection.collection_id,
                message=f"Priority '{collection.priority}' must be one of {sorted(approved['priorities'])}.",
            )
        )
    for tech in collection.techniques:
        if approved.get("techniques") and tech not in approved["techniques"]:
            issues.append(
                LintIssue(
                    rule_code="SYNTAX-TAXONOMY",
                    severity="error",
                    field="techniques",
                    target_id=collection.collection_id,
                    message=f"Technique '{tech}' is not in the approved ATT&CK techniques list.",
                )
            )

    for rule in collection.rules:
        if approved.get("rule_types") and rule.rule_type not in approved["rule_types"]:
            issues.append(
                LintIssue(
                    rule_code="SYNTAX-TAXONOMY",
                    severity="error",
                    field="rule_type",
                    target_id=rule.rule_id,
                    message=f"Rule type '{rule.rule_type}' is not an approved backend platform.",
                )
            )
        if approved.get("data_sources") and rule.data_source not in approved["data_sources"]:
            issues.append(
                LintIssue(
                    rule_code="SYNTAX-TAXONOMY",
                    severity="error",
                    field="data_source",
                    target_id=rule.rule_id,
                    message=f"Data source '{rule.data_source}' is not in the approved data sources list.",
                )
            )
        if approved.get("result_modes") and rule.result_mode not in approved["result_modes"]:
            issues.append(
                LintIssue(
                    rule_code="SYNTAX-TAXONOMY",
                    severity="error",
                    field="result_mode",
                    target_id=rule.rule_id,
                    message=f"Result mode '{rule.result_mode}' is not in the approved result modes list.",
                )
            )
        if rule.priority_override and approved.get("priorities") and rule.priority_override not in approved["priorities"]:
            issues.append(
                LintIssue(
                    rule_code="SYNTAX-TAXONOMY",
                    severity="error",
                    field="priority_override",
                    target_id=rule.rule_id,
                    message=f"Priority override '{rule.priority_override}' is not in the approved priorities list.",
                )
            )
    return issues


def _has_balanced_delimiters(text: str) -> tuple[bool, str | None]:
    in_single = False
    in_double = False
    escaped = False
    paren_depth = 0
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif not in_single and not in_double:
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth -= 1
                if paren_depth < 0:
                    return False, "Unbalanced closing parenthesis ')' in query."
    if in_double:
        return False, "Unclosed double quote '\"' in query."
    if in_single:
        return False, "Unclosed single quote \"'\" in query."
    if paren_depth != 0:
        return False, "Unbalanced opening parenthesis '(' in query."
    return True, None


@register_lint_rule(
    code="SYNTAX-BACKEND-QUERY",
    name="Backend Query & Sigma Syntax Validator",
    description="Validates Sigma YAML structure (logsource, detection, condition) and SIEM query syntax (SPL, XQL, KQL, ES|QL).",
    details=(
        "Inspects each platform rule's 'rule_type' and 'query'. For Sigma rules, verifies valid YAML containing "
        "'logsource', 'detection', and a 'condition' referencing defined selections. For SPL/XQL/KQL/ES|QL queries, "
        "verifies balanced quotes/parentheses, rejects trailing pipes, and checks XQL dataset/preset prefixes."
    ),
    default_severity="error",
    scope="query",
    checked_fields=["rule_type", "query"],
)
def check_backend_query_syntax(collection: RuleCollection, _ctx: LintContext) -> list[LintIssue]:
    issues: list[LintIssue] = []
    for rule in collection.rules:
        query = (rule.query or "").strip()
        if not query:
            issues.append(
                LintIssue(
                    rule_code="SYNTAX-BACKEND-QUERY",
                    severity="error",
                    field="query",
                    target_id=rule.rule_id,
                    message=f"Rule '{rule.rule_id}' query cannot be empty.",
                )
            )
            continue

        if rule.rule_type == "Sigma":
            try:
                parsed = yaml.safe_load(query)
            except yaml.YAMLError as exc:
                issues.append(
                    LintIssue(
                        rule_code="SYNTAX-BACKEND-QUERY",
                        severity="error",
                        field="query",
                        target_id=rule.rule_id,
                        message=f"Sigma rule is not valid YAML: {exc}",
                    )
                )
                continue
            if not isinstance(parsed, dict):
                issues.append(
                    LintIssue(
                        rule_code="SYNTAX-BACKEND-QUERY",
                        severity="error",
                        field="query",
                        target_id=rule.rule_id,
                        message="Sigma rule must parse to a YAML mapping containing 'logsource' and 'detection'.",
                    )
                )
                continue
            missing_keys = [k for k in ("logsource", "detection") if k not in parsed]
            if missing_keys:
                issues.append(
                    LintIssue(
                        rule_code="SYNTAX-BACKEND-QUERY",
                        severity="error",
                        field="query",
                        target_id=rule.rule_id,
                        message=f"Sigma rule missing required top-level block(s): {', '.join(missing_keys)}.",
                    )
                )
                continue
            detection = parsed.get("detection")
            if not isinstance(detection, dict) or "condition" not in detection:
                issues.append(
                    LintIssue(
                        rule_code="SYNTAX-BACKEND-QUERY",
                        severity="error",
                        field="query",
                        target_id=rule.rule_id,
                        message="Sigma 'detection' block must include a 'condition' expression.",
                    )
                )
            else:
                defined_blocks = {k for k in detection.keys() if k != "condition"}
                cond_tokens = re.findall(r"[A-Za-z0-9_*]+", str(detection["condition"]))
                reserved = {"and", "or", "not", "1", "all", "of", "them"}
                for tok in cond_tokens:
                    if tok.lower() in reserved or "*" in tok:
                        continue
                    if tok not in defined_blocks:
                        issues.append(
                            LintIssue(
                                rule_code="SYNTAX-BACKEND-QUERY",
                                severity="error",
                                field="query",
                                target_id=rule.rule_id,
                                message=f"Sigma condition references undefined selection '{tok}'.",
                            )
                        )
        else:
            ok, delim_err = _has_balanced_delimiters(query)
            if not ok and delim_err:
                issues.append(
                    LintIssue(
                        rule_code="SYNTAX-BACKEND-QUERY",
                        severity="error",
                        field="query",
                        target_id=rule.rule_id,
                        message=delim_err,
                    )
                )
            if query.endswith("|"):
                issues.append(
                    LintIssue(
                        rule_code="SYNTAX-BACKEND-QUERY",
                        severity="error",
                        field="query",
                        target_id=rule.rule_id,
                        message="Query ends with a trailing pipe '|' without a command stage.",
                    )
                )
            if rule.rule_type == "XSIAM" and not re.match(r"^(dataset|preset|config|datamodel)\b", query, re.IGNORECASE):
                issues.append(
                    LintIssue(
                        rule_code="SYNTAX-BACKEND-QUERY",
                        severity="warning",
                        field="query",
                        target_id=rule.rule_id,
                        message="XSIAM XQL queries typically start with 'dataset =', 'preset =', or 'datamodel'.",
                    )
                )
    return issues
