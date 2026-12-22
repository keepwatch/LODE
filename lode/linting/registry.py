"""Plugin-style registry for LODE syntax and metadata lint rules.

New lint rules can be added by decorating a function with `@register_lint_rule(...)`
or dropping a Python module into a custom plugin directory and calling
`registry.load_plugin_directory(path)`.
"""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
from pathlib import Path
from typing import Any, Callable

from lode.models import LintIssue, LintReport, RuleCollection


@dataclass
class LintContext:
    """Context supplied to every lint check function."""

    approved_taxonomies: dict[str, set[str]]
    raw_taxonomies: dict[str, list[dict[str, Any]]]
    existing_collections: list[RuleCollection]


LintCheckFn = Callable[[RuleCollection, LintContext], list[LintIssue]]


@dataclass
class LintRuleDefinition:
    """Metadata and callable for a registered lint rule."""

    code: str
    name: str
    description: str
    default_severity: str
    scope: str  # "collection" | "rule" | "schedule" | "query"
    check: LintCheckFn
    enabled: bool = True


class LintRegistry:
    """Extensible registry of collection and rule syntax linters."""

    def __init__(self) -> None:
        self._rules: dict[str, LintRuleDefinition] = {}

    def register(
        self,
        *,
        code: str,
        name: str,
        description: str,
        default_severity: str = "error",
        scope: str = "collection",
    ) -> Callable[[LintCheckFn], LintCheckFn]:
        def decorator(fn: LintCheckFn) -> LintCheckFn:
            self._rules[code] = LintRuleDefinition(
                code=code,
                name=name,
                description=description,
                default_severity=default_severity,
                scope=scope,
                check=fn,
            )
            return fn

        return decorator

    def list_rules(self) -> list[dict[str, Any]]:
        return [
            {
                "code": r.code,
                "name": r.name,
                "description": r.description,
                "default_severity": r.default_severity,
                "scope": r.scope,
                "enabled": r.enabled,
            }
            for r in self._rules.values()
        ]

    def load_plugin_directory(self, directory: Path | str) -> int:
        """Dynamically load extra lint rule `.py` files from an external directory."""
        plugin_dir = Path(directory)
        if not plugin_dir.is_dir():
            return 0
        loaded = 0
        for py_file in sorted(plugin_dir.glob("*.py")):
            if py_file.name.startswith("_"):
                continue
            spec = importlib.util.spec_from_file_location(f"lode_lint_plugin_{py_file.stem}", py_file)
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                loaded += 1
        return loaded

    def lint_collection(self, collection: RuleCollection, context: LintContext) -> LintReport:
        issues: list[LintIssue] = []
        for rule_def in self._rules.values():
            if not rule_def.enabled:
                continue
            issues.extend(rule_def.check(collection, context))
        errors = sum(1 for i in issues if i.severity == "error")
        warnings = sum(1 for i in issues if i.severity == "warning")
        return LintReport(
            valid=(errors == 0),
            error_count=errors,
            warning_count=warnings,
            issues=issues,
        )


default_registry = LintRegistry()
register_lint_rule = default_registry.register
