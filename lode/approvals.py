"""Conditional approval classifier and zero-token GitHub branch/PR URL builders for LODE.

Conditional approval policy:
- Every new rule (not yet released) requires Manager Approval before release.
- Promoting an existing rule to 'alert' mode requires Peer Approval.
- Moving an active/previously-running rule to 'test' or 'disabled' requires Peer Approval.
- All other edits to existing rules or collection metadata require no peer approval (auto-merge / direct save).
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Literal
from urllib.parse import urlencode
import uuid
import yaml

from lode.models import (
    ACTIVE_RUNNING_MODES,
    ApprovalProposal,
    DetectionRule,
    RuleCollection,
)


DEFAULT_GITHUB_REPO = "keepwatch/LODE"
MAX_URL_QUERY_CHARS = 6500


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", text.strip().lower()).strip("-")
    return slug[:48] or "collection"


def collection_to_yaml(collection: RuleCollection | None) -> str:
    if collection is None:
        return ""
    return yaml.safe_dump(collection.model_dump(mode="json"), sort_keys=False, allow_unicode=True)


def evaluate_rule_approval_requirement(
    existing_rule: DetectionRule | None,
    proposed_rule: DetectionRule,
) -> tuple[Literal["manager", "peer"] | None, list[str]]:
    """Return (required_role, trigger_reasons) for a single rule mutation, or (None, []) if direct/auto-merge."""
    if existing_rule is None or not existing_rule.released:
        reasons = [f"New rule '{proposed_rule.rule_id}' requires Manager Approval before initial release."]
        return "manager", reasons

    reasons: list[str] = []
    if proposed_rule.result_mode == "alert" and existing_rule.result_mode != "alert":
        reasons.append(
            f"Setting rule '{proposed_rule.rule_id}' from '{existing_rule.result_mode}' to 'alert' mode requires Peer Approval."
        )
    elif (
        proposed_rule.result_mode in {"test", "disabled"}
        and proposed_rule.result_mode != existing_rule.result_mode
        and (existing_rule.result_mode in ACTIVE_RUNNING_MODES or existing_rule.has_run_active)
    ):
        reasons.append(
            f"Setting previously running rule '{proposed_rule.rule_id}' from '{existing_rule.result_mode}' to '{proposed_rule.result_mode}' requires Peer Approval."
        )

    if reasons:
        return "peer", reasons
    return None, []


def evaluate_collection_change(
    existing_collection: RuleCollection | None,
    proposed_collection: RuleCollection,
) -> tuple[Literal["manager", "peer"] | None, list[str], list[str]]:
    """Evaluate an entire collection update and return (highest_required_role, reasons, affected_rule_ids)."""
    existing_by_id: dict[str, DetectionRule] = {}
    if existing_collection is not None:
        existing_by_id = {r.rule_id: r for r in existing_collection.rules}

    highest_role: Literal["manager", "peer"] | None = None
    all_reasons: list[str] = []
    gated_rule_ids: list[str] = []

    if existing_collection is not None and existing_collection.collection_id != proposed_collection.collection_id:
        highest_role = "manager"
        all_reasons.append(
            f"Collection ID cannot be changed from '{existing_collection.collection_id}' to '{proposed_collection.collection_id}'."
        )

    for rule in proposed_collection.rules:
        prev = existing_by_id.get(rule.rule_id)
        role, reasons = evaluate_rule_approval_requirement(prev, rule)
        if role is not None:
            gated_rule_ids.append(rule.rule_id)
            all_reasons.extend(reasons)
            if role == "manager":
                highest_role = "manager"
            elif highest_role is None:
                highest_role = "peer"

    if existing_collection is not None:
        proposed_ids = {r.rule_id for r in proposed_collection.rules}
        for old_rule in existing_collection.rules:
            if old_rule.rule_id not in proposed_ids:
                highest_role = "manager"
                gated_rule_ids.append(old_rule.rule_id)
                all_reasons.append(
                    f"Removing platform rule '{old_rule.rule_id}' requires Manager Approval."
                )

    return highest_role, all_reasons, gated_rule_ids


def finalize_rule_lifecycle_flags(
    existing_collection: RuleCollection | None,
    approved_collection: RuleCollection,
) -> RuleCollection:
    """Update `released` and `has_run_active` flags when changes are persisted."""
    existing_by_id = {r.rule_id: r for r in (existing_collection.rules if existing_collection else [])}
    updated_rules: list[DetectionRule] = []
    for rule in approved_collection.rules:
        prev = existing_by_id.get(rule.rule_id)
        was_active = prev.has_run_active if prev else False
        now_active = was_active or (rule.result_mode in ACTIVE_RUNNING_MODES)
        updated_rules.append(
            rule.model_copy(
                update={
                    "released": True,
                    "has_run_active": now_active,
                }
            )
        )
    return approved_collection.model_copy(update={"rules": updated_rules})


def build_github_proposal_urls(
    existing_collection: RuleCollection | None,
    proposed_collection: RuleCollection,
    repo_slug: str = DEFAULT_GITHUB_REPO,
    base_branch: str = "main",
    existing_rel_path: str | None = None,
) -> dict[str, Any]:
    """Construct zero-token GitHub URLs that open a branch/PR or Action-converted Proposal without direct write access."""
    required_role, reasons, gated_ids = evaluate_collection_change(existing_collection, proposed_collection)
    staged = finalize_rule_lifecycle_flags(existing_collection, proposed_collection)
    yaml_body = collection_to_yaml(staged)

    approval_label = (
        "approval:manager"
        if required_role == "manager"
        else "approval:peer"
        if required_role == "peer"
        else "approval:auto-merge"
    )
    tier_text = (
        "Manager Approval Required (New or Removed Platform Rule)"
        if required_role == "manager"
        else "Peer Approval Required (Result-Mode Gate)"
        if required_role == "peer"
        else "Direct Auto-Merge (Existing Rule Metadata/Query Edit)"
    )

    target_rel_path = (
        existing_rel_path
        or f"detections/collections/{proposed_collection.collection_id}-{_slugify(proposed_collection.title)}.yaml"
    )

    title = f"[LODE] {proposed_collection.collection_id}: {proposed_collection.title}"
    reason_bullets = "\n".join(f"- {r}" for r in reasons) if reasons else "- Existing rule edit (no peer approval required)."

    issue_markdown = (
        f"<!-- lode-proposal-v1 kind=collection -->\n"
        f"### LODE Validated Change Proposal\n"
        f"- **Collection ID**: `{proposed_collection.collection_id}`\n"
        f"- **Target File**: `{target_rel_path}`\n"
        f"- **Conditional Approval Tier**: **{tier_text}** (`{approval_label}`)\n"
        f"{reason_bullets}\n\n"
        f"```yaml\n{yaml_body}```\n"
    )

    issue_params = urlencode(
        {
            "labels": f"lode-proposal,{approval_label}",
            "title": title,
            "body": issue_markdown,
        }
    )
    issue_to_pr_url = f"https://github.com/{repo_slug}/issues/new?{issue_params}"

    # GitHub native /new/<branch> fork-and-PR URL (pre-fills ?filename= & ?value= for read-only users via auto-fork)
    is_new_collection = existing_collection is None
    new_target_path = (
        target_rel_path
        if is_new_collection
        else f"detections/incoming/{proposed_collection.collection_id}-proposal.yaml"
    )
    new_file_params = urlencode(
        {
            "filename": new_target_path,
            "value": yaml_body,
            "message": title,
            "description": f"Conditional Gate: {tier_text}\n\n{reason_bullets}",
        }
    )
    web_fork_pr_url = f"https://github.com/{repo_slug}/new/{base_branch}?{new_file_params}"
    web_edit_url = f"https://github.com/{repo_slug}/edit/{base_branch}/{target_rel_path}"

    url_truncated = len(issue_to_pr_url) > MAX_URL_QUERY_CHARS or len(web_fork_pr_url) > MAX_URL_QUERY_CHARS

    return {
        "required_role": required_role,
        "approval_label": approval_label,
        "approval_tier_summary": tier_text,
        "reasons": reasons,
        "affected_rule_ids": gated_ids,
        "target_file": target_rel_path,
        "yaml_content": yaml_body,
        "issue_markdown": issue_markdown,
        "url_exceeds_safe_length": url_truncated,
        "issue_to_pr_url": issue_to_pr_url,
        "web_fork_pr_url": web_fork_pr_url,
        "web_edit_url": web_edit_url,
        "open_pulls_queue_url": f"https://github.com/{repo_slug}/pulls",
    }


def build_taxonomy_proposal_url(
    section: str,
    items: list[dict[str, Any]],
    repo_slug: str = DEFAULT_GITHUB_REPO,
) -> dict[str, Any]:
    """Construct a compact zero-token GitHub proposal URL for updating one section of detections/taxonomies.yaml."""
    payload = {"section": section, "items": items}
    yaml_body = yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
    title = f"[LODE] Update Taxonomy Field List: {section}"
    issue_markdown = (
        f"<!-- lode-proposal-v1 kind=taxonomy_section section={section} -->\n"
        f"### LODE Taxonomy Field List Update\n"
        f"- **Target File**: `detections/taxonomies.yaml`\n"
        f"- **Section**: `{section}`\n"
        f"- **Conditional Approval Tier**: **Manager Approval Required** (`approval:manager`)\n\n"
        f"```yaml\n{yaml_body}```\n"
    )
    issue_params = urlencode(
        {
            "labels": "lode-proposal,lode-taxonomy,approval:manager",
            "title": title,
            "body": issue_markdown,
        }
    )
    issue_to_pr_url = f"https://github.com/{repo_slug}/issues/new?{issue_params}"
    return {
        "section": section,
        "title": title,
        "issue_markdown": issue_markdown,
        "issue_to_pr_url": issue_to_pr_url,
        "web_edit_url": f"https://github.com/{repo_slug}/edit/main/detections/taxonomies.yaml",
        "url_exceeds_safe_length": len(issue_to_pr_url) > MAX_URL_QUERY_CHARS,
    }


def build_governance_proposal_url(
    governance: dict[str, Any],
    repo_slug: str = DEFAULT_GITHUB_REPO,
) -> dict[str, Any]:
    """Construct a zero-token GitHub proposal URL for updating detections/governance.yaml."""
    yaml_body = yaml.safe_dump(governance, sort_keys=False, allow_unicode=True)
    title = "[LODE] Update Governance & Reviewer Tiers"
    issue_markdown = (
        f"<!-- lode-proposal-v1 kind=governance -->\n"
        f"### LODE Governance Configuration Update\n"
        f"- **Target File**: `detections/governance.yaml`\n"
        f"- **Conditional Approval Tier**: **Manager Approval Required** (`approval:manager`)\n\n"
        f"```yaml\n{yaml_body}```\n"
    )
    issue_params = urlencode(
        {
            "labels": "lode-proposal,approval:manager",
            "title": title,
            "body": issue_markdown,
        }
    )
    issue_to_pr_url = f"https://github.com/{repo_slug}/issues/new?{issue_params}"
    return {
        "title": title,
        "issue_markdown": issue_markdown,
        "issue_to_pr_url": issue_to_pr_url,
        "web_edit_url": f"https://github.com/{repo_slug}/edit/main/detections/governance.yaml",
        "url_exceeds_safe_length": len(issue_to_pr_url) > MAX_URL_QUERY_CHARS,
    }


def evaluate_pr_reviews(
    required_role: Literal["manager", "peer"] | None,
    reviews: list[dict[str, Any]],
    proposer_login: str,
    governance: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate GitHub PR reviews against detections/governance.yaml (including solo_testing_mode)."""
    if required_role is None:
        return {
            "state": "success",
            "satisfied": True,
            "required_role": None,
            "description": "Direct edit — eligible for auto-merge once lint passes.",
            "approvers": [],
        }

    solo = governance.get("solo_testing_mode") or {}
    solo_enabled = bool(solo.get("enabled", False))
    solo_role = str(solo.get("active_role_for_keepwatch", "manager")).strip().lower()
    allow_self = bool(solo.get("allow_proposer_self_approval", False)) if solo_enabled else False

    managers = {str(u).strip().lower() for u in (governance.get("managers") or [])}
    peers = {str(u).strip().lower() for u in (governance.get("peers") or [])}

    # Latest meaningful review state per user (ignore bare COMMENTED if they already APPROVED/CHANGES_REQUESTED)
    latest_by_user: dict[str, str] = {}
    for rev in reviews:
        user_obj = rev.get("user") or {}
        login = str(user_obj.get("login") or "").strip().lower()
        rev_state = str(rev.get("state") or "").strip().upper()
        if not login or rev_state not in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
            continue
        latest_by_user[login] = rev_state

    def _effective_roles(login: str) -> set[str]:
        if solo_enabled and login == "keepwatch":
            if solo_role == "manager":
                return {"manager", "peer"}
            if solo_role == "peer":
                return {"peer"}
            return set()
        roles: set[str] = set()
        if login in managers:
            roles.update({"manager", "peer"})
        if login in peers:
            roles.add("peer")
        return roles

    proposer_norm = (proposer_login or "").strip().lower()
    blocking_users: list[str] = []
    qualified_approvers: list[str] = []
    underprivileged_approvers: list[tuple[str, str]] = []

    for login, rev_state in latest_by_user.items():
        if rev_state == "CHANGES_REQUESTED":
            blocking_users.append(login)
            continue
        if rev_state != "APPROVED":
            continue
        if login == proposer_norm and not allow_self:
            underprivileged_approvers.append((login, "self-approval disallowed"))
            continue
        eff_roles = _effective_roles(login)
        if required_role in eff_roles:
            qualified_approvers.append(login)
        else:
            sim_label = solo_role if (solo_enabled and login == "keepwatch") else (
                "peer" if "peer" in eff_roles else "contributor"
            )
            underprivileged_approvers.append((login, f"role '{sim_label}'"))

    if blocking_users:
        return {
            "state": "failure",
            "satisfied": False,
            "required_role": required_role,
            "description": f"Changes requested by @{', @'.join(blocking_users)}.",
            "approvers": qualified_approvers,
        }

    if qualified_approvers:
        return {
            "state": "success",
            "satisfied": True,
            "required_role": required_role,
            "description": f"Approved by @{', @'.join(qualified_approvers)} (satisfies {required_role} gate).",
            "approvers": qualified_approvers,
        }

    if underprivileged_approvers:
        who, reason = underprivileged_approvers[-1]
        return {
            "state": "failure",
            "satisfied": False,
            "required_role": required_role,
            "description": f"Blocked: @{who} ({reason}) cannot satisfy {required_role} approval gate.",
            "approvers": [],
        }

    return {
        "state": "pending",
        "satisfied": False,
        "required_role": required_role,
        "description": f"Awaiting {required_role} approval on GitHub PR.",
        "approvers": [],
    }


def create_proposal(
    existing_collection: RuleCollection | None,
    proposed_collection: RuleCollection,
    required_role: Literal["manager", "peer"],
    reasons: list[str],
    affected_rule_ids: list[str],
    submitted_by: str = "alex.chen@secops.local",
    repo_slug: str = DEFAULT_GITHUB_REPO,
) -> ApprovalProposal:
    """Create a lightweight pending review queue item linking out to GitHub PR review."""
    staged = finalize_rule_lifecycle_flags(existing_collection, proposed_collection)
    urls = build_github_proposal_urls(existing_collection, proposed_collection, repo_slug=repo_slug)
    prop_id = f"PR-{uuid.uuid4().hex[:5].upper()}"
    target_rules = ", ".join(affected_rule_ids) if affected_rule_ids else proposed_collection.collection_id
    summary = (
        f"New rule release ({target_rules}) in {proposed_collection.collection_id}"
        if required_role == "manager"
        else f"Result-mode change ({target_rules}) in {proposed_collection.collection_id}"
    )
    return ApprovalProposal(
        proposal_id=prop_id,
        collection_id=proposed_collection.collection_id,
        rule_id=target_rules,
        action_summary=summary,
        required_role=required_role,
        trigger_reasons=reasons,
        submitted_by=submitted_by,
        created_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        status="pending",
        github_pr_url=urls["open_pulls_queue_url"],
        github_proposal_url=urls["issue_to_pr_url"],
        after_collection=staged,
    )
