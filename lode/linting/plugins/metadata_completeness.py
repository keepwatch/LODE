"""Example file-based multi-property lint plugin loaded automatically from lode/linting/plugins/."""

from __future__ import annotations

from lode.linting.registry import LintContext, register_lint_rule
from lode.models import LintIssue, RuleCollection


@register_lint_rule(
    code="META-ANALYST-INSTRUCTIONS",
    name="Alert-Mode Analyst Instructions Completeness",
    description="Warns when a collection contains an active 'alert' rule without analyst triage instructions.",
    details=(
        "Demonstrates non-query, multi-property linting added directly via a Python file in GitHub "
        "(lode/linting/plugins/). Checks collection-level 'analyst_instructions' alongside each "
        "platform rule's 'result_mode' so SOC analysts never receive an alert without triage guidance."
    ),
    default_severity="warning",
    scope="rule",
    checked_fields=["analyst_instructions", "result_mode"],
)
def check_alert_instructions_present(collection: RuleCollection, _ctx: LintContext) -> list[LintIssue]:
    issues: list[LintIssue] = []
    if not (collection.analyst_instructions or "").strip():
        for rule in collection.rules:
            if rule.result_mode == "alert":
                issues.append(
                    LintIssue(
                        rule_code="META-ANALYST-INSTRUCTIONS",
                        severity="warning",
                        field="analyst_instructions",
                        target_id=rule.rule_id,
                        message=(
                            f"Rule '{rule.rule_id}' uses result_mode='alert' but collection "
                            "'analyst_instructions' is empty. Add triage guidance for SOC analysts."
                        ),
                    )
                )
    return issues
