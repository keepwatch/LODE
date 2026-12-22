"""Extensible linting framework for LODE."""

from pathlib import Path

from lode.linting.registry import LintContext, LintRegistry, LintRuleDefinition, default_registry, register_lint_rule
import lode.linting.builtin_rules as _builtin_rules  # noqa: F401

default_registry.load_plugin_directory(Path(__file__).resolve().parent / "plugins")

__all__ = [
    "LintContext",
    "LintRegistry",
    "LintRuleDefinition",
    "default_registry",
    "register_lint_rule",
]
