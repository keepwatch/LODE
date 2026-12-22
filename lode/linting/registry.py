"""Plugin-style registry for LODE syntax and metadata lint rules.

New lint rules can be added by decorating a function with `@register_lint_rule(...)`
or dropping a Python module into a custom plugin directory and calling
`registry.load_plugin_directory(path)`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import importlib.util
import inspect
from pathlib import Path
from typing import Any, Callable

from lode.models import LintIssue, LintReport, RuleCollection


REPO_ROOT = Path(__file__).resolve().parent.parent.parent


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
    checked_fields: list[str] = field(default_factory=list)
    details: str = ""
    source_file: str = ""
    start_line: int = 1
    end_line: int = 1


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
        checked_fields: list[str] | None = None,
        details: str = "",
    ) -> Callable[[LintCheckFn], LintCheckFn]:
        def decorator(fn: LintCheckFn) -> LintCheckFn:
            rel_file = ""
            start_line = 1
            end_line = 1
            try:
                src_file = inspect.getsourcefile(fn)
                if src_file:
                    src_path = Path(src_file).resolve()
                    try:
                        rel_file = src_path.relative_to(REPO_ROOT).as_posix()
                    except ValueError:
                        rel_file = src_path.name
                src_lines, start_line = inspect.getsourcelines(fn)
                end_line = start_line + len(src_lines) - 1
            except (OSError, TypeError):
                pass

            self._rules[code] = LintRuleDefinition(
                code=code,
                name=name,
                description=description,
                default_severity=default_severity,
                scope=scope,
                check=fn,
                checked_fields=list(checked_fields or []),
                details=details or description,
                source_file=rel_file,
                start_line=start_line,
                end_line=end_line,
            )
            return fn

        return decorator

    def list_rules(self, repo_slug: str = "keepwatch/LODE", branch: str = "main") -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in self._rules.values():
            gh_url = ""
            if r.source_file:
                gh_url = (
                    f"https://github.com/{repo_slug}/blob/{branch}/{r.source_file}"
                    f"#L{r.start_line}-L{r.end_line}"
                )
            out.append(
                {
                    "code": r.code,
                    "name": r.name,
                    "description": r.description,
                    "details": r.details,
                    "default_severity": r.default_severity,
                    "scope": r.scope,
                    "enabled": r.enabled,
                    "checked_fields": list(r.checked_fields),
                    "source_file": r.source_file,
                    "start_line": r.start_line,
                    "end_line": r.end_line,
                    "github_url": gh_url,
                }
            )
        return out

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
