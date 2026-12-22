"""Joined rule search (global free-text + per-field contains) and CSV/JSON column export."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from lode.models import JoinedRuleRecord


EXPORTABLE_COLUMNS: list[tuple[str, str]] = [
    ("rule_id", "Rule ID"),
    ("collection_id", "Collection ID"),
    ("title", "Title"),
    ("suffix", "Suffix"),
    ("computed_alert_name", "Computed Alert Name"),
    ("rule_type", "Rule Type"),
    ("data_source", "Data Source"),
    ("result_mode", "Result Mode"),
    ("effective_priority", "Effective Priority"),
    ("collection_priority", "Collection Priority"),
    ("priority_override", "Priority Override"),
    ("category", "Category"),
    ("techniques", "Techniques"),
    ("cron_pattern", "Cron Pattern"),
    ("start_time", "Start Time"),
    ("end_time", "End Time"),
    ("description", "Description"),
    ("analyst_instructions", "Analyst Instructions"),
    ("query", "Query / Detection Logic"),
    ("released", "Released"),
]

VALID_COLUMN_KEYS = [k for k, _ in EXPORTABLE_COLUMNS]


def _field_to_searchable_text(record: JoinedRuleRecord, field_name: str) -> str:
    val = getattr(record, field_name, None)
    if val is None:
        return ""
    if isinstance(val, list):
        return "; ".join(str(x) for x in val)
    if isinstance(val, dict):
        return json.dumps(val, sort_keys=True)
    return str(val)


def search_joined_rules(
    records: list[JoinedRuleRecord],
    q: str | None = None,
    field_filters: dict[str, str] | None = None,
) -> list[JoinedRuleRecord]:
    """Filter flat joined rule records using global free-text `q` and per-field `contains` filters."""
    results = records
    if q and q.strip():
        needle = q.strip().lower()
        filtered: list[JoinedRuleRecord] = []
        for rec in results:
            haystack = " ".join(_field_to_searchable_text(rec, col) for col in VALID_COLUMN_KEYS).lower()
            if needle in haystack:
                filtered.append(rec)
        results = filtered

    if field_filters:
        for field_key, substr in field_filters.items():
            if not substr or not substr.strip() or field_key not in VALID_COLUMN_KEYS:
                continue
            needle = substr.strip().lower()
            results = [
                rec
                for rec in results
                if needle in _field_to_searchable_text(rec, field_key).lower()
            ]
    return results


def project_joined_columns(
    records: list[JoinedRuleRecord],
    columns: list[str] | None = None,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Project joined rule rows onto all columns or a requested subset of columns."""
    selected = [c for c in (columns or VALID_COLUMN_KEYS) if c in VALID_COLUMN_KEYS]
    if not selected:
        selected = list(VALID_COLUMN_KEYS)

    projected: list[dict[str, Any]] = []
    for rec in records:
        data = rec.model_dump(mode="json")
        projected.append({col: data.get(col) for col in selected})
    return selected, projected


def export_joined_rules_csv(
    records: list[JoinedRuleRecord],
    columns: list[str] | None = None,
) -> str:
    """Serialize joined rule records (with collection metadata flattened in) to CSV."""
    selected, rows = project_joined_columns(records, columns)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=selected)
    writer.writeheader()
    for row in rows:
        flat_row: dict[str, Any] = {}
        for k, v in row.items():
            if isinstance(v, list):
                flat_row[k] = "; ".join(str(item) for item in v)
            elif v is None:
                flat_row[k] = ""
            else:
                flat_row[k] = v
        writer.writerow(flat_row)
    return buf.getvalue()


def export_joined_rules_json(
    records: list[JoinedRuleRecord],
    columns: list[str] | None = None,
) -> str:
    """Serialize joined rule records (with collection metadata flattened in) to formatted JSON."""
    _selected, rows = project_joined_columns(records, columns)
    return json.dumps(rows, indent=2)
