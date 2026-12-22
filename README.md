# LODE — Library of Detection Engineering

**LODE** is an open-source multi-SIEM detection metadata, pre-CI linting, conditional GitHub PR routing, flat joined search/export, and OCSF execution control plane built on top of Detection-as-Code (YAML + Sigma & native SIEM queries).

## Interactive Demo in This Repository

- **GitHub Pages / Static Browser Mode (`docs/index.html`)**: `docs/` contains a pre-compiled, zero-server interactive build produced by `lode build-site --output-dir docs --repo keepwatch/LODE`. Enable **GitHub Pages** (`Settings → Pages → GitHub Actions` or `Deploy from a branch: main /docs`) to host it live, or open `docs/index.html` directly in any browser.
- **Full-Stack Local Mode**: Run `lode serve --port 8000` to launch the FastAPI REST API + Web UI.

## Key Capabilities

1. **Pre-CI Syntax, GUID & Schedule Validation**:
   - Enforces **UUIDv4 GUIDs** on every `rule_id` (compatible with Sigma `id:` UUIDs), validates 5-field cron syntax and relative lookback offsets, warns on cron-vs-window blind spots (e.g., `0 * * * *` paired with `-30m` to `now`), checks approved taxonomy values, and validates Sigma/SPL/XQL/KQL syntax **before** a commit or CI run.
2. **Structured Field Search & Flat Joined Exports**:
   - Free-text search or per-field `contains` filters across the library. Every query and CSV/JSON export flattens collection-level metadata onto each GUID rule row.
3. **Zero-Token GitHub URL Submission & Conditional PR Approvals**:
   - **No per-user repo write grants required**: the editor generates pre-filled GitHub URLs (`/issues/new?labels=lode-proposal...` paired with `.github/workflows/lode-url-proposal-to-pr.yml`, plus `/new/main?filename=...&value=...` web fork-and-PR URLs) so users with read/issue access can submit validated changes in one click.
   - **Conditional Approval Classification** (`lode classify-change`):
     - **New rule GUID** → `approval:manager` (**Manager Approval** required before initial release).
     - **Existing rule → `alert`** or **active running rule → `test`/`disabled`** → `approval:peer` (**Peer Approval** required).
     - **All other edits to existing rules** → `approval:auto-merge` (eligible for immediate merge once `lode lint` passes).
   - **Lightweight Pending GitHub Review Queue**: Instead of duplicating PR review UI, LODE displays a pending review queue counter that links reviewers directly to open GitHub Pull Requests.
4. **Extensible Sigma → SIEM → OCSF v1.1 → SOAR Result-Mode Pipeline**:
   - Compiles Sigma rules (`@register_sigma_target`), executes and verifies SIEM jobs (`@register_backend`), normalizes per-backend fields into **OCSF v1.1 Detection Findings (`class_uid: 2004`)** (`@register_ocsf_mapper`), and runs per-`result_mode` SOAR scripts (`@register_mode_handler`).

---

## CLI Commands

```bash
pip install -e ".[dev]"

# Run pre-CI syntax, GUID, and cron-vs-window linter
lode lint

# Classify conditional approval tier for a modified collection YAML
lode classify-change --before base.yaml --after proposed.yaml

# Rebuild static interactive GitHub Pages demo into docs/
lode build-site --output-dir docs --repo keepwatch/LODE

# Export flat joined rule+collection records
lode export --format csv --columns rule_id,collection_id,computed_alert_name,result_mode,effective_priority

# Dry-run Sigma conversion -> SIEM job check -> OCSF v1.1 -> SOAR mode handler
lode run a7c93e14-6b28-4f55-9d13-2e84f1a9c102 --target-backend XSIAM

# Launch FastAPI server + UI
lode serve --port 8000
```
