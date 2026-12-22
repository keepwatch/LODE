"""YAML Detection-as-Code filesystem repository for collections, taxonomies, and proposals."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any
import yaml

from lode.models import ApprovalProposal, JoinedRuleRecord, RuleCollection, join_rule_with_collection


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", text.strip().lower()).strip("-")
    return slug[:48] or "collection"


class DetectionStore:
    """Reads and writes YAML Detection-as-Code files from a detections directory."""

    def __init__(self, root_dir: Path | str | None = None) -> None:
        if root_dir is None:
            root_dir = Path(__file__).resolve().parent.parent / "detections"
        self.root_dir = Path(root_dir)
        self.collections_dir = self.root_dir / "collections"
        self.proposals_dir = self.root_dir / "proposals"
        self.taxonomies_path = self.root_dir / "taxonomies.yaml"
        self.governance_path = self.root_dir / "governance.yaml"
        self.collections_dir.mkdir(parents=True, exist_ok=True)
        self.proposals_dir.mkdir(parents=True, exist_ok=True)

    def load_taxonomies(self) -> dict[str, list[dict[str, Any]]]:
        if not self.taxonomies_path.exists():
            return {
                "categories": [],
                "techniques": [],
                "priorities": [],
                "rule_types": [],
                "data_sources": [],
                "result_modes": [],
            }
        with self.taxonomies_path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        return data

    def save_taxonomies(self, taxonomies: dict[str, list[dict[str, Any]]]) -> Path:
        with self.taxonomies_path.open("w", encoding="utf-8") as fh:
            yaml.safe_dump(taxonomies, fh, sort_keys=False, allow_unicode=True)
        return self.taxonomies_path

    def load_governance(self) -> dict[str, Any]:
        default_gov: dict[str, Any] = {
            "solo_testing_mode": {
                "enabled": True,
                "active_role_for_keepwatch": "manager",
                "allow_proposer_self_approval": True,
            },
            "managers": ["keepwatch"],
            "peers": ["keepwatch"],
            "auto_merge_direct_edits": True,
        }
        if not self.governance_path.exists():
            return default_gov
        with self.governance_path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        if not isinstance(data, dict):
            return default_gov
        merged = {**default_gov, **data}
        merged["solo_testing_mode"] = {
            **default_gov["solo_testing_mode"],
            **(data.get("solo_testing_mode") or {}),
        }
        return merged

    def save_governance(self, governance: dict[str, Any]) -> Path:
        with self.governance_path.open("w", encoding="utf-8") as fh:
            yaml.safe_dump(governance, fh, sort_keys=False, allow_unicode=True)
        return self.governance_path

    def approved_values(self) -> dict[str, set[str]]:
        raw = self.load_taxonomies()
        return {
            key: {item["value"] for item in items if isinstance(item, dict) and "value" in item}
            for key, items in raw.items()
            if isinstance(items, list)
        }

    def list_collections(self) -> list[RuleCollection]:
        collections: list[RuleCollection] = []
        for path in sorted(self.collections_dir.glob("*.y*ml")):
            with path.open("r", encoding="utf-8") as fh:
                payload = yaml.safe_load(fh)
            if payload:
                collections.append(RuleCollection.model_validate(payload))
        collections.sort(key=lambda c: c.collection_id)
        return collections

    def get_collection(self, collection_id: str) -> RuleCollection | None:
        for col in self.list_collections():
            if col.collection_id == collection_id:
                return col
        return None

    def _find_collection_file(self, collection_id: str) -> Path | None:
        for path in sorted(self.collections_dir.glob("*.y*ml")):
            with path.open("r", encoding="utf-8") as fh:
                payload = yaml.safe_load(fh) or {}
            if payload.get("collection_id") == collection_id:
                return path
        return None

    def save_collection(self, collection: RuleCollection) -> Path:
        existing_path = self._find_collection_file(collection.collection_id)
        if existing_path is None:
            filename = f"{collection.collection_id}-{_slugify(collection.title)}.yaml"
            existing_path = self.collections_dir / filename
        payload = collection.model_dump(mode="json")
        with existing_path.open("w", encoding="utf-8") as fh:
            yaml.safe_dump(payload, fh, sort_keys=False, allow_unicode=True)
        return existing_path

    def list_joined_rules(self) -> list[JoinedRuleRecord]:
        rows: list[JoinedRuleRecord] = []
        for col in self.list_collections():
            for rule in col.rules:
                rows.append(join_rule_with_collection(col, rule))
        return rows

    def find_rule(self, rule_id: str) -> tuple[RuleCollection, int] | None:
        for col in self.list_collections():
            for idx, rule in enumerate(col.rules):
                if rule.rule_id == rule_id:
                    return col, idx
        return None

    def list_proposals(self, status: str | None = None) -> list[ApprovalProposal]:
        proposals: list[ApprovalProposal] = []
        for path in sorted(self.proposals_dir.glob("*.y*ml")):
            with path.open("r", encoding="utf-8") as fh:
                payload = yaml.safe_load(fh)
            if payload:
                prop = ApprovalProposal.model_validate(payload)
                if status is None or prop.status == status:
                    proposals.append(prop)
        proposals.sort(key=lambda p: p.created_at, reverse=True)
        return proposals

    def get_proposal(self, proposal_id: str) -> ApprovalProposal | None:
        for prop in self.list_proposals():
            if prop.proposal_id == proposal_id:
                return prop
        return None

    def save_proposal(self, proposal: ApprovalProposal) -> Path:
        path = self.proposals_dir / f"{proposal.proposal_id}.yaml"
        with path.open("w", encoding="utf-8") as fh:
            yaml.safe_dump(proposal.model_dump(mode="json"), fh, sort_keys=False, allow_unicode=True)
        return path
