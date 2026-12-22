# Deploying LODE in a Developer-Restricted Environment (GitHub Enterprise + Pages + Actions + Tines)

When traditional web hosting and databases are unavailable — and your available stack consists of **GitHub Enterprise (Repos, Actions CI/CD, internal GitHub Pages)**, **Tines** (with network/API access to SIEMs and SOAR), and **M365/SharePoint** (no SIEM network access) — LODE runs as a **100% static GitHub Pages frontend** backed by **GitHub Actions** and **Tines Stories**.

## 1. Zero-Token Submission Without Granting Per-User Write Access

In GitHub Enterprise, set the repository visibility to **`Internal`** (so all org users have read + issue visibility without granting per-user write permissions). LODE constructs two pre-filled GitHub URLs directly in the browser once Pre-CI validation passes:

1. **Pre-Filled Proposal URL (`/issues/new?labels=lode-proposal,approval:...&title=...&body=...`)** *(Recommended)*:
   - Works identically for **new collections** and **edits to existing collections** with 100% pre-filled YAML and creates zero personal forks.
   - `.github/workflows/lode-url-proposal-to-pr.yml` immediately extracts the YAML, re-runs `lode lint`, creates branch `lode/proposal-<id>` using `GITHUB_TOKEN`, opens the Pull Request, tags it with `approval:auto-merge`, `approval:peer`, or `approval:manager`, comments the PR URL back, and closes the issue.
2. **Native GitHub Web Fork-and-PR URL (`/new/main?filename=...&value=...`)**:
   - Uses GitHub's native web editor query parameters. When a user without write access clicks **Propose changes**, GitHub automatically creates a background fork, commits a branch, and opens a Pull Request.
   - *(Note: GitHub ignores `?value=` on `/edit/main/<existing-file>`, and browser URLs cap around ~6.5 KB, which is why Option 1 + clipboard fallback is preferred for editing existing multi-rule collections.)*

## 2. Native GitHub PR Reviews + Lightweight Queue Pointer

- LODE does not duplicate GitHub's diff/approval UI. Its header badge displays **Pending GitHub Reviews** (fetched live from the GitHub Pulls API or compiled `bundle.json`) so Peer Reviewers and Managers know when to click straight into GitHub PRs.
- `.github/workflows/lode-ci-and-pages.yml` runs `lode classify-change` on every PR diff:
  - **Existing rule metadata/query edits** (`approval:auto-merge`): Eligible for immediate auto-merge once `lode lint` passes.
  - **`-> alert` or `active -> test/disabled`** (`approval:peer`): Requests review from `@org/detection-peers`.
  - **New rule GUID** (`approval:manager`): Triggers Manager review / GitHub Environment gate (`@org/detection-managers`).

## 3. Tines Execution, OCSF Unification & SOAR Routing

- On merge to `main`, GitHub Actions compiles Sigma rules into destination SPL/XQL/KQL queries and pushes the manifest to **Tines**.
- **Tines Stories** evaluate collection `cron_pattern` + relative `start_time`/`end_time`, execute searches against Splunk/XSIAM/Sentinel/Elastic, verify clean job return, normalize vendor fields into **OCSF v1.1 Detection Findings (`class_uid: 2004`)**, and branch by `result_mode` to integrate with SOAR / Case Management.
