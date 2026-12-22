/* LODE Universal Frontend Controller
 * Runs seamlessly in TWO modes:
 * 1) Connected API Mode (`lode serve` FastAPI backend on /api/*)
 * 2) Zero-Backend Static / GitHub Pages Mode (`docs/index.html` inside keepwatch/LODE)
 */

const GUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{2,47}$/;
const ACTIVE_MODES = new Set(['alert', 'correlate', 'context', 'forensic']);

const state = {
  staticMode: Boolean(window.__LODE_STATIC_BUNDLE__),
  githubRepo: 'keepwatch/LODE',
  taxonomies: {},
  columns: [],
  collections: [],
  proposals: [],
  liveGithubPrs: [],
  customLintRules: [],
  builtinLintMeta: [],
  searchQuery: '',
  fieldFilters: {},
  editingCollection: null,
  originalEditingCollection: null,
  pickerConfig: null,
  exportSelectedCols: new Set(),
};

function generateGuid() {
  if (window.crypto && typeof window.crypto.randomUUID === 'function') {
    return window.crypto.randomUUID();
  }
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === 'x' ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

function slugify(str) {
  return String(str || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || 'collection';
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add('hidden'), 3600);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/* ---------------- CLIENT-SIDE PRE-CI LINTER (SHARED BY STATIC & LIVE PREVIEW) ---------------- */
function parseOffsetMinutes(expr) {
  const s = String(expr || '').trim().toLowerCase();
  if (s === 'now' || s === '0' || s === '0m' || s === '0s') return 0;
  const m = s.match(/^-(\d+(?:\.\d+)?)([smhdw])(?:@[smhdw])?$/);
  if (!m) return null;
  const mult = { s: 1 / 60, m: 1, h: 60, d: 1440, w: 10080 }[m[2]];
  return -parseFloat(m[1]) * mult;
}

function expandCronToken(tok, minV, maxV) {
  const set = new Set();
  for (const raw of tok.split(',')) {
    const part = raw.trim();
    if (!part) return null;
    let step = 1;
    let base = part;
    if (part.includes('/')) {
      const sp = part.split('/');
      if (sp.length !== 2 || !/^\d+$/.test(sp[1]) || Number(sp[1]) <= 0) return null;
      base = sp[0];
      step = Number(sp[1]);
    }
    let lo;
    let hi;
    if (base === '*') {
      lo = minV;
      hi = maxV;
    } else if (base.includes('-')) {
      const b = base.split('-');
      if (b.length !== 2 || !/^\d+$/.test(b[0]) || !/^\d+$/.test(b[1])) return null;
      lo = Number(b[0]);
      hi = Number(b[1]);
      if (lo > hi || lo < minV || hi > maxV) return null;
    } else if (/^\d+$/.test(base)) {
      const v = Number(base);
      if (v < minV || v > maxV) return null;
      lo = v;
      hi = part.includes('/') ? maxV : v;
    } else {
      return null;
    }
    for (let i = lo; i <= hi; i += step) set.add(i);
  }
  return Array.from(set).sort((a, b) => a - b);
}

function parseCronInterval(cron) {
  const parts = String(cron || '').trim().split(/\s+/);
  if (parts.length !== 5) {
    return { ok: false, err: 'Cron pattern must have 5 space-separated fields (minute hour dom month dow).' };
  }
  const bounds = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];
  const names = ['minute', 'hour', 'day-of-month', 'month', 'day-of-week'];
  const exp = [];
  for (let i = 0; i < 5; i++) {
    const vals = expandCronToken(parts[i], bounds[i][0], bounds[i][1]);
    if (!vals || !vals.length) {
      return { ok: false, err: `Invalid cron ${names[i]} field '${parts[i]}'.` };
    }
    exp.push(vals);
  }
  const [mins, hrs, doms, , dows] = exp;
  if (hrs.length === 24 && doms.length === 31 && dows.length >= 7) {
    if (mins.length === 1) return { ok: true, interval: 60 };
    const gaps = mins.slice(1).map((v, i) => v - mins[i]);
    gaps.push(60 - mins[mins.length - 1] + mins[0]);
    return { ok: true, interval: Math.max(...gaps) };
  }
  const marks = [];
  hrs.forEach((h) => mins.forEach((m) => marks.push(h * 60 + m)));
  marks.sort((a, b) => a - b);
  if (doms.length === 31 && dows.length >= 7) {
    if (marks.length === 1) return { ok: true, interval: 1440 };
    const gaps = marks.slice(1).map((v, i) => v - marks[i]);
    gaps.push(1440 - marks[marks.length - 1] + marks[0]);
    return { ok: true, interval: Math.max(...gaps) };
  }
  return { ok: true, interval: 10080 };
}

function runClientLint(col) {
  const issues = [];
  if (!ID_RE.test(col.collection_id || '')) {
    issues.push({
      rule_code: 'SYNTAX-ID-REQUIRED',
      severity: 'error',
      field: 'collection_id',
      target_id: col.collection_id,
      message: 'collection_id must be 3-48 alphanumeric/dash/underscore characters.',
    });
  }
  if (!String(col.title || '').trim()) {
    issues.push({
      rule_code: 'SYNTAX-ID-REQUIRED',
      severity: 'error',
      field: 'title',
      target_id: col.collection_id,
      message: 'Collection Title is required.',
    });
  }

  const otherRuleIds = new Set();
  state.collections.forEach((c) => {
    if (c.collection_id !== col.collection_id) {
      (c.rules || []).forEach((r) => otherRuleIds.add(r.rule_id));
    }
  });
  const localIds = new Set();
  (col.rules || []).forEach((r) => {
    if (!GUID_RE.test(r.rule_id || '')) {
      issues.push({
        rule_code: 'SYNTAX-ID-REQUIRED',
        severity: 'error',
        field: 'rule_id',
        target_id: r.rule_id,
        message: `Rule ID '${r.rule_id}' must be a valid GUID/UUID (e.g., 'd4e81f20-3a9b-4c12-8e71-9b02c4d6e101').`,
      });
    }
    if (localIds.has(r.rule_id) || otherRuleIds.has(r.rule_id)) {
      issues.push({
        rule_code: 'SYNTAX-ID-REQUIRED',
        severity: 'error',
        field: 'rule_id',
        target_id: r.rule_id,
        message: `Duplicate rule GUID '${r.rule_id}' across detection library.`,
      });
    }
    localIds.add(r.rule_id);
  });

  const c = parseCronInterval(col.cron_pattern);
  if (!c.ok) {
    issues.push({
      rule_code: 'SYNTAX-SCHEDULE',
      severity: 'error',
      field: 'cron_pattern',
      target_id: col.collection_id,
      message: c.err,
    });
  }
  const sMin = parseOffsetMinutes(col.start_time);
  const eMin = parseOffsetMinutes(col.end_time);
  if (sMin === null) {
    issues.push({
      rule_code: 'SYNTAX-SCHEDULE',
      severity: 'error',
      field: 'start_time',
      target_id: col.collection_id,
      message: `Invalid start_time '${col.start_time}'. Expected relative offset like '-65m', '-30m', or '-1h'.`,
    });
  }
  if (eMin === null) {
    issues.push({
      rule_code: 'SYNTAX-SCHEDULE',
      severity: 'error',
      field: 'end_time',
      target_id: col.collection_id,
      message: `Invalid end_time '${col.end_time}'. Expected 'now' or relative offset like '-5m'.`,
    });
  }
  if (sMin !== null && eMin !== null) {
    if (sMin >= eMin) {
      issues.push({
        rule_code: 'SYNTAX-SCHEDULE',
        severity: 'error',
        field: 'start_time',
        target_id: col.collection_id,
        message: `start_time ('${col.start_time}') must be earlier than end_time ('${col.end_time}').`,
      });
    } else if (c.ok) {
      const span = eMin - sMin;
      if (span < c.interval) {
        issues.push({
          rule_code: 'SCHED-WINDOW-MISMATCH',
          severity: 'warning',
          field: 'start_time',
          target_id: col.collection_id,
          message: `Cron '${col.cron_pattern}' runs every ${c.interval}m, but lookback window ('${col.start_time}' to '${col.end_time}') spans only ${span}m — leaving a ${c.interval - span}m blind spot.`,
        });
      } else if (span > Math.max(c.interval * 3, c.interval + 60)) {
        issues.push({
          rule_code: 'SCHED-WINDOW-MISMATCH',
          severity: 'warning',
          field: 'start_time',
          target_id: col.collection_id,
          message: `Lookback window (${span}m) exceeds 3x the cron interval (${c.interval}m), risking duplicate alerts.`,
        });
      }
    }
  }

  (col.rules || []).forEach((r) => {
    const q = String(r.query || '').trim();
    if (!q) {
      issues.push({
        rule_code: 'SYNTAX-BACKEND-QUERY',
        severity: 'error',
        field: 'query',
        target_id: r.rule_id,
        message: 'Rule query cannot be empty.',
      });
      return;
    }
    if (r.rule_type === 'Sigma') {
      if (!/logsource\s*:/i.test(q) || !/detection\s*:/i.test(q) || !/condition\s*:/i.test(q)) {
        issues.push({
          rule_code: 'SYNTAX-BACKEND-QUERY',
          severity: 'error',
          field: 'query',
          target_id: r.rule_id,
          message: "Sigma YAML must contain 'logsource:', 'detection:', and 'condition:'.",
        });
      }
    } else {
      const dq = (q.match(/(?<!\\)"/g) || []).length;
      if (dq % 2 !== 0) {
        issues.push({
          rule_code: 'SYNTAX-BACKEND-QUERY',
          severity: 'error',
          field: 'query',
          target_id: r.rule_id,
          message: 'Unclosed double quote (") in query.',
        });
      }
      if (q.endsWith('|')) {
        issues.push({
          rule_code: 'SYNTAX-BACKEND-QUERY',
          severity: 'error',
          field: 'query',
          target_id: r.rule_id,
          message: "Query ends with a trailing pipe '|'.",
        });
      }
    }

    state.customLintRules.forEach((cr) => {
      if (cr.regex.test(q)) {
        issues.push({
          rule_code: cr.code,
          severity: cr.default_severity,
          field: 'query',
          target_id: r.rule_id,
          message: cr.description,
        });
      }
    });
  });

  const error_count = issues.filter((i) => i.severity === 'error').length;
  const warning_count = issues.filter((i) => i.severity === 'warning').length;
  return { valid: error_count === 0, error_count, warning_count, issues };
}

/* ---------------- YAML SERIALIZER & ZERO-TOKEN GITHUB URL BUILDER ---------------- */
function serializeCollectionYaml(col) {
  const escYaml = (v) => JSON.stringify(String(v ?? ''));
  const lines = [
    `collection_id: ${escYaml(col.collection_id)}`,
    `title: ${escYaml(col.title)}`,
    `description: ${escYaml(col.description || '')}`,
    `analyst_instructions: ${escYaml(col.analyst_instructions || '')}`,
    `cron_pattern: ${escYaml(col.cron_pattern)}`,
    `start_time: ${escYaml(col.start_time)}`,
    `end_time: ${escYaml(col.end_time)}`,
    `category: ${escYaml(col.category)}`,
    `techniques:`,
  ];
  (col.techniques || []).forEach((t) => lines.push(`  - ${escYaml(t)}`));
  lines.push(`priority: ${escYaml(col.priority)}`);
  lines.push(`rules:`);
  (col.rules || []).forEach((r) => {
    lines.push(`  - rule_id: ${escYaml(r.rule_id)}`);
    lines.push(`    suffix: ${escYaml(r.suffix || '')}`);
    lines.push(`    rule_type: ${escYaml(r.rule_type)}`);
    lines.push(`    data_source: ${escYaml(r.data_source)}`);
    lines.push(`    result_mode: ${escYaml(r.result_mode)}`);
    lines.push(`    priority_override: ${r.priority_override ? escYaml(r.priority_override) : 'null'}`);
    lines.push(`    released: ${Boolean(r.released)}`);
    lines.push(`    has_run_active: ${Boolean(r.has_run_active)}`);
    lines.push(`    query: |`);
    String(r.query || '')
      .split('\n')
      .forEach((ql) => lines.push(`      ${ql}`));
  });
  return lines.join('\n') + '\n';
}

function computeApprovalGate(orig, col) {
  const origMap = {};
  if (orig && orig.collection_id === col.collection_id) {
    (orig.rules || []).forEach((r) => (origMap[r.rule_id] = r));
  }
  let role = null;
  const reasons = [];
  const gatedIds = [];

  for (const r of col.rules || []) {
    const prev = origMap[r.rule_id];
    if (!prev || !prev.released) {
      role = 'manager';
      gatedIds.push(r.rule_id);
      reasons.push(`New rule GUID '${r.rule_id}' requires Manager Approval before release.`);
    } else if (r.result_mode === 'alert' && prev.result_mode !== 'alert') {
      if (!role) role = 'peer';
      gatedIds.push(r.rule_id);
      reasons.push(`Setting '${r.rule_id}' from '${prev.result_mode}' to 'alert' requires Peer Approval.`);
    } else if (
      (r.result_mode === 'test' || r.result_mode === 'disabled') &&
      r.result_mode !== prev.result_mode &&
      (ACTIVE_MODES.has(prev.result_mode) || prev.has_run_active)
    ) {
      if (!role) role = 'peer';
      gatedIds.push(r.rule_id);
      reasons.push(`Setting active rule '${r.rule_id}' from '${prev.result_mode}' to '${r.result_mode}' requires Peer Approval.`);
    }
  }
  return { role, reasons, gatedIds };
}

function buildGithubUrlsClient(orig, col) {
  const gate = computeApprovalGate(orig, col);
  const staged = JSON.parse(JSON.stringify(col));
  const origMap = {};
  if (orig) (orig.rules || []).forEach((r) => (origMap[r.rule_id] = r));
  (staged.rules || []).forEach((r) => {
    const prev = origMap[r.rule_id];
    r.released = true;
    r.has_run_active = Boolean((prev && prev.has_run_active) || ACTIVE_MODES.has(r.result_mode));
  });

  const yamlText = serializeCollectionYaml(staged);
  const label = gate.role === 'manager' ? 'approval:manager' : gate.role === 'peer' ? 'approval:peer' : 'approval:auto-merge';
  const tier =
    gate.role === 'manager'
      ? 'Manager Approval Required (New Rule Release)'
      : gate.role === 'peer'
      ? 'Peer Approval Required (Result-Mode Transition)'
      : 'Direct Auto-Merge (Existing Rule Edit — No Peer Review Needed)';

  const targetFile = `detections/collections/${col.collection_id}-${slugify(col.title)}.yaml`;
  const title = `[LODE] ${col.collection_id}: ${col.title}`;
  const bullets = gate.reasons.length
    ? gate.reasons.map((x) => `- ${x}`).join('\n')
    : '- Existing rule edit (auto-merge eligible once CI lint passes).';

  const issueBody =
    `### LODE Pre-Validated Detection Change\n` +
    `- **Collection ID**: \`${col.collection_id}\`\n` +
    `- **Target File**: \`${targetFile}\`\n` +
    `- **Conditional Approval Gate**: **${tier}** (\`${label}\`)\n` +
    `${bullets}\n\n` +
    `\`\`\`yaml\n${yamlText}\`\`\`\n`;

  const issueParams = new URLSearchParams({
    labels: `lode-proposal,${label}`,
    title,
    body: issueBody,
  });
  const issueUrl = `https://github.com/${state.githubRepo}/issues/new?${issueParams.toString()}`;

  const forkTarget = orig ? `detections/incoming/${col.collection_id}-proposal.yaml` : targetFile;
  const forkParams = new URLSearchParams({
    filename: forkTarget,
    value: yamlText,
    message: title,
    description: `Conditional Gate: ${tier}\n\n${bullets}`,
  });
  const webForkUrl = `https://github.com/${state.githubRepo}/new/main?${forkParams.toString()}`;

  return { gate, yamlText, issueUrl, webForkUrl, tier, label };
}

/* ---------------- DATA BOOTSTRAP (API OR STATIC BUNDLE) ---------------- */
async function apiFetch(path, options = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const errJson = await res.json();
      detail = typeof errJson.detail === 'string' ? errJson.detail : JSON.stringify(errJson.detail);
    } catch (_) {}
    throw new Error(detail);
  }
  return res.json();
}

async function tryFetchLiveGithubOpenPrs() {
  try {
    const res = await fetch(`https://api.github.com/repos/${state.githubRepo}/pulls?state=open&per_page=15`, {
      headers: { Accept: 'application/vnd.github+json' },
    });
    if (!res.ok) return;
    const prs = await res.json();
    if (Array.isArray(prs) && prs.length > 0) {
      state.liveGithubPrs = prs.map((pr) => {
        const labels = (pr.labels || []).map((l) => l.name);
        const reqRole = labels.includes('approval:manager') ? 'manager' : 'peer';
        return {
          proposal_id: `PR #${pr.number}`,
          collection_id: 'GitHub PR',
          action_summary: pr.title,
          required_role: reqRole,
          trigger_reasons: labels.length ? [`Labels: ${labels.join(', ')}`] : ['Open Pull Request on GitHub'],
          submitted_by: pr.user?.login || 'github-user',
          created_at: pr.created_at,
          github_pr_url: pr.html_url,
        };
      });
      updateBadges();
    }
  } catch (_) {
    // Private repo or offline: silently use seeded/local proposals
  }
}

async function bootstrap() {
  if (!state.staticMode) {
    try {
      const [taxRes, colRes, propRes, lintRulesRes] = await Promise.all([
        apiFetch('/api/taxonomies'),
        apiFetch('/api/collections'),
        apiFetch('/api/proposals?status=pending'),
        apiFetch('/api/lint/rules'),
      ]);
      state.githubRepo = taxRes.github_repo || 'keepwatch/LODE';
      state.taxonomies = taxRes.taxonomies;
      state.columns = taxRes.columns;
      state.collections = colRes.collections;
      state.proposals = propRes.proposals;
      state.builtinLintMeta = lintRulesRes.rules;
    } catch (_) {
      // Fallback to ./data/bundle.json if served via GitHub Pages without inline bundle
      const bundleRes = await fetch('./data/bundle.json');
      window.__LODE_STATIC_BUNDLE__ = await bundleRes.json();
      state.staticMode = true;
    }
  }

  if (state.staticMode && window.__LODE_STATIC_BUNDLE__) {
    const b = window.__LODE_STATIC_BUNDLE__;
    state.githubRepo = b.github_repo || 'keepwatch/LODE';
    state.taxonomies = b.taxonomies;
    state.columns = b.columns;
    state.collections = JSON.parse(JSON.stringify(b.collections));
    state.proposals = JSON.parse(JSON.stringify(b.proposals || []));
    state.builtinLintMeta = b.lint_rules || [];
  }

  state.exportSelectedCols = new Set(state.columns.map((c) => c.key));
  document.getElementById('gh-all-pulls-link').href = `https://github.com/${state.githubRepo}/pulls`;

  populateFilterFieldDropdown();
  populateEditorCollectionSwitcher();
  populatePipelineRuleDropdown();
  renderLintRulesDirectory();
  refreshJoinedRulesView();
  updateBadges();
  tryFetchLiveGithubOpenPrs();

  if (state.collections.length > 0 && !state.editingCollection) {
    loadCollectionIntoEditor(state.collections[0].collection_id);
  }
}

function getAllJoinedRules() {
  const rows = [];
  state.collections.forEach((col) => {
    const rep = runClientLint(col);
    const hasSchedWarn = rep.issues.some((i) => i.rule_code === 'SCHED-WINDOW-MISMATCH');
    (col.rules || []).forEach((r) => {
      const cleanSuffix = (r.suffix || '').trim();
      rows.push({
        rule_id: r.rule_id,
        collection_id: col.collection_id,
        title: col.title,
        suffix: r.suffix || '',
        computed_alert_name: cleanSuffix ? `${col.title} - ${cleanSuffix}` : col.title,
        rule_type: r.rule_type,
        data_source: r.data_source,
        result_mode: r.result_mode,
        effective_priority: r.priority_override || col.priority,
        collection_priority: col.priority,
        priority_override: r.priority_override || '',
        category: col.category,
        techniques: col.techniques || [],
        cron_pattern: col.cron_pattern,
        start_time: col.start_time,
        end_time: col.end_time,
        description: col.description || '',
        analyst_instructions: col.analyst_instructions || '',
        query: r.query || '',
        released: Boolean(r.released),
        _hasSchedWarn: hasSchedWarn,
      });
    });
  });
  return rows;
}

function filterJoinedRows(rows) {
  let out = rows;
  if (state.searchQuery.trim()) {
    const needle = state.searchQuery.trim().toLowerCase();
    out = out.filter((rec) =>
      state.columns.some((c) => {
        const v = rec[c.key];
        const s = Array.isArray(v) ? v.join('; ') : String(v ?? '');
        return s.toLowerCase().includes(needle);
      })
    );
  }
  Object.entries(state.fieldFilters).forEach(([k, substr]) => {
    if (!substr || !substr.trim()) return;
    const needle = substr.trim().toLowerCase();
    out = out.filter((rec) => {
      const v = rec[k];
      const s = Array.isArray(v) ? v.join('; ') : String(v ?? '');
      return s.toLowerCase().includes(needle);
    });
  });
  return out;
}

function activePendingReviews() {
  return state.liveGithubPrs.length > 0 ? state.liveGithubPrs : state.proposals;
}

function updateBadges() {
  const allRules = getAllJoinedRules();
  document.getElementById('badge-rules-count').textContent = allRules.length;
  document.getElementById('badge-pending-reviews').textContent = activePendingReviews().length;
}

/* ---------------- TAB NAVIGATION ---------------- */
document.querySelectorAll('.nav-tab').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

function switchTab(tabName) {
  document.querySelectorAll('.nav-tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tabName));
  ['library', 'editor', 'pipeline'].forEach((name) => {
    document.getElementById(`view-${name}`).classList.toggle('hidden', name !== tabName);
  });
  if (tabName === 'pipeline') runPipelineSimulation();
}

/* ---------------- PENDING GITHUB REVIEW QUEUE MODAL ---------------- */
document.getElementById('btn-open-review-queue').addEventListener('click', () => {
  renderReviewQueueModal();
  document.getElementById('review-queue-modal').classList.remove('hidden');
});
document.getElementById('review-queue-close-btn').addEventListener('click', () => {
  document.getElementById('review-queue-modal').classList.add('hidden');
});

function renderReviewQueueModal() {
  const items = activePendingReviews();
  const container = document.getElementById('review-queue-list');
  if (items.length === 0) {
    container.innerHTML = `<div style="padding:1.5rem; text-align:center; color:var(--text-muted);">No open Pull Requests awaiting Peer or Manager review.</div>`;
    return;
  }
  container.innerHTML = items
    .map((p) => {
      const badge =
        p.required_role === 'manager'
          ? `<span class="badge mode-alert">Manager Approval (New Rule Release)</span>`
          : `<span class="badge mode-correlate">Peer Approval (Mode Gate)</span>`;
      const targetUrl = p.github_pr_url || `https://github.com/${state.githubRepo}/pulls`;
      return `
        <div style="border:1px solid var(--border-subtle); border-radius:var(--radius-sm); padding:0.75rem 0.9rem; display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:0.75rem;">
          <div style="min-width:0; flex:1 1 320px;">
            <div style="display:flex; align-items:center; gap:0.5rem; flex-wrap:wrap;">
              <strong class="mono">${escapeHtml(p.proposal_id)}</strong>
              ${badge}
              <span style="font-size:12px; color:var(--text-muted);">by ${escapeHtml(p.submitted_by)}</span>
            </div>
            <div style="font-weight:600; margin-top:0.2rem;">${escapeHtml(p.action_summary)}</div>
            <div style="font-size:12px; color:var(--text-secondary); margin-top:0.15rem;">
              ${(p.trigger_reasons || []).map((r) => escapeHtml(r)).join(' &middot; ')}
            </div>
          </div>
          <a class="btn btn-sm btn-primary" href="${escapeHtml(targetUrl)}" target="_blank" rel="noopener" style="text-decoration:none;">
            Review Diff on GitHub &#8599;
          </a>
        </div>
      `;
    })
    .join('');
}

/* ---------------- VIEW 1: LIBRARY SEARCH & JOINED TABLE ---------------- */
function populateFilterFieldDropdown() {
  const sel = document.getElementById('filter-field-select');
  sel.innerHTML = state.columns
    .map((c) => `<option value="${escapeHtml(c.key)}">${escapeHtml(c.label)}</option>`)
    .join('');
}

function refreshJoinedRulesView() {
  const params = new URLSearchParams();
  if (state.searchQuery.trim()) params.set('q', state.searchQuery.trim());
  Object.entries(state.fieldFilters).forEach(([k, v]) => {
    if (v && v.trim()) params.set(k, v.trim());
  });
  const qs = params.toString();
  const allRows = getAllJoinedRules();
  const matched = filterJoinedRows(allRows);

  document.getElementById('api-query-readout').textContent = `GET /api/rules${qs ? '?' + qs : ''}   // ${matched.length} of ${allRows.length} joined rule rows`;
  updateBadges();
  renderActiveFilters();
  renderLibraryTable(matched);
}

function renderActiveFilters() {
  const bar = document.getElementById('active-filters-bar');
  const entries = Object.entries(state.fieldFilters);
  if (entries.length === 0) {
    bar.classList.add('hidden');
    bar.innerHTML = '';
    return;
  }
  bar.classList.remove('hidden');
  bar.innerHTML = entries
    .map(
      ([k, v]) =>
        `<span class="filter-chip">${escapeHtml(k)} contains "${escapeHtml(v)}" <button type="button" data-rm-filter="${escapeHtml(k)}">&times;</button></span>`
    )
    .join('');
  bar.querySelectorAll('[data-rm-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      delete state.fieldFilters[btn.dataset.rmFilter];
      refreshJoinedRulesView();
    });
  });
}

function renderLibraryTable(rows) {
  const tbody = document.getElementById('library-tbody');
  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="9" style="text-align:center; padding:2rem; color:var(--text-muted);">No rules match the current search or field filters.</td></tr>`;
    return;
  }
  tbody.innerHTML = rows
    .map((r) => {
      const prioNote = r.priority_override
        ? `<span class="prio-${escapeHtml(r.effective_priority)}">${escapeHtml(r.effective_priority)}</span> <span style="font-size:11px; color:var(--text-muted);">(overrides ${escapeHtml(r.collection_priority)})</span>`
        : `<span class="prio-${escapeHtml(r.effective_priority)}">${escapeHtml(r.effective_priority)}</span>`;
      const techs = (r.techniques || [])
        .map((t) => `<div style="font-size:11.5px; color:var(--text-secondary);">${escapeHtml(t.split(' - ')[0])}</div>`)
        .join('');
      return `
        <tr>
          <td>
            <div class="mono" style="font-weight:600; font-size:11.5px;" title="${escapeHtml(r.rule_id)}">${escapeHtml(r.rule_id)}</div>
            <div class="mono" style="font-size:11.5px; color:var(--text-muted);">${escapeHtml(r.collection_id)}</div>
          </td>
          <td>
            <div style="font-weight:600;">${escapeHtml(r.computed_alert_name)}</div>
            <div style="font-size:11.5px; color:var(--text-muted);">Title: ${escapeHtml(r.title)} | Suffix: ${escapeHtml(r.suffix || '—')}</div>
          </td>
          <td><span class="platform-tag">${escapeHtml(r.rule_type)}</span></td>
          <td><span class="badge mode-${escapeHtml(r.result_mode)}">${escapeHtml(r.result_mode)}</span></td>
          <td>${prioNote}</td>
          <td>${escapeHtml(r.data_source)}</td>
          <td>
            <div style="font-weight:500; font-size:12px;">${escapeHtml(r.category)}</div>
            ${techs}
          </td>
          <td>
            <div class="mono" style="font-size:12px;">${escapeHtml(r.cron_pattern)}</div>
            <div class="mono" style="font-size:11.5px; color:var(--text-secondary);">${escapeHtml(r.start_time)} &rarr; ${escapeHtml(r.end_time)}</div>
            ${r._hasSchedWarn ? `<div style="font-size:11px; color:var(--status-warn); font-weight:600;">&#9888; Window mismatch</div>` : ''}
          </td>
          <td>
            <div style="display:flex; gap:0.35rem;">
              <button class="btn btn-sm" type="button" data-edit-col="${escapeHtml(r.collection_id)}">Edit</button>
              <button class="btn btn-sm" type="button" data-dryrun-rule="${escapeHtml(r.rule_id)}">Run</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join('');

  tbody.querySelectorAll('[data-edit-col]').forEach((btn) => {
    btn.addEventListener('click', () => {
      loadCollectionIntoEditor(btn.dataset.editCol);
      switchTab('editor');
    });
  });
  tbody.querySelectorAll('[data-dryrun-rule]').forEach((btn) => {
    btn.addEventListener('click', () => {
      populatePipelineRuleDropdown();
      document.getElementById('pipeline-rule-select').value = btn.dataset.dryrunRule;
      switchTab('pipeline');
    });
  });
}

document.getElementById('global-search-input').addEventListener('input', (e) => {
  state.searchQuery = e.target.value;
  refreshJoinedRulesView();
});

document.getElementById('btn-add-field-filter').addEventListener('click', () => {
  const field = document.getElementById('filter-field-select').value;
  const val = document.getElementById('filter-value-input').value;
  if (!val.trim()) return;
  state.fieldFilters[field] = val.trim();
  document.getElementById('filter-value-input').value = '';
  refreshJoinedRulesView();
});

document.getElementById('filter-value-input').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') document.getElementById('btn-add-field-filter').click();
});

document.getElementById('btn-clear-filters').addEventListener('click', () => {
  state.searchQuery = '';
  state.fieldFilters = {};
  document.getElementById('global-search-input').value = '';
  document.getElementById('filter-value-input').value = '';
  refreshJoinedRulesView();
});

document.getElementById('btn-new-collection').addEventListener('click', () => {
  initBlankCollectionInEditor();
  switchTab('editor');
});

/* ---------------- TYPE-TO-FILTER APPROVED LIST MODAL ---------------- */
function openApprovedPicker({ title, items, multi = false, currentValue, allowEmptyLabel = null, onSelect }) {
  const selectedSet = new Set(
    multi ? (Array.isArray(currentValue) ? currentValue : []) : currentValue ? [currentValue] : []
  );
  state.pickerConfig = { title, items, multi, selectedSet, allowEmptyLabel, onSelect };

  document.getElementById('picker-modal-title').textContent = title;
  const filterInput = document.getElementById('picker-filter-input');
  filterInput.value = '';
  document.getElementById('picker-footer').classList.toggle('hidden', !multi && !allowEmptyLabel);
  renderPickerOptions('');
  document.getElementById('picker-modal').classList.remove('hidden');
  setTimeout(() => filterInput.focus(), 20);
}

function renderPickerOptions(filterText) {
  const cfg = state.pickerConfig;
  if (!cfg) return;
  const needle = (filterText || '').trim().toLowerCase();
  const allOptions = [];
  if (cfg.allowEmptyLabel) {
    allOptions.push({ value: '', description: cfg.allowEmptyLabel, _isEmptyOption: true });
  }
  cfg.items.forEach((it) => allOptions.push(it));

  const matched = allOptions.filter((it) => {
    if (!needle) return true;
    const hay = `${it.value} ${it.description || ''} ${it.category || ''} ${it.language || ''} ${(it.tactic_ids || []).join(' ')}`.toLowerCase();
    return hay.includes(needle);
  });

  document.getElementById('picker-match-meta').textContent = `Showing ${matched.length} of ${allOptions.length} approved values`;
  const listEl = document.getElementById('picker-options-list');
  listEl.innerHTML = matched
    .map((it) => {
      const isSelected = it._isEmptyOption ? cfg.selectedSet.size === 0 : cfg.selectedSet.has(it.value);
      const sub = it.description || it.category || it.language || (it.tactic_ids ? `Tactics: ${it.tactic_ids.join(', ')}` : '');
      return `
        <div class="picker-option ${isSelected ? 'selected' : ''}" data-val="${escapeHtml(it.value)}">
          <input type="${cfg.multi ? 'checkbox' : 'radio'}" ${isSelected ? 'checked' : ''} tabindex="-1" style="margin-top:3px;" />
          <div>
            <div style="font-weight:600; font-size:13px;">${escapeHtml(it._isEmptyOption ? cfg.allowEmptyLabel : it.value)}</div>
            ${sub && !it._isEmptyOption ? `<div style="font-size:11.5px; color:var(--text-muted);">${escapeHtml(sub)}</div>` : ''}
          </div>
        </div>
      `;
    })
    .join('');

  listEl.querySelectorAll('.picker-option').forEach((row) => {
    row.addEventListener('click', () => {
      const val = row.dataset.val;
      if (cfg.multi) {
        if (cfg.selectedSet.has(val)) cfg.selectedSet.delete(val);
        else cfg.selectedSet.add(val);
        renderPickerOptions(document.getElementById('picker-filter-input').value);
      } else {
        cfg.onSelect(val || null);
        closePickerModal();
      }
    });
  });
}

function closePickerModal() {
  document.getElementById('picker-modal').classList.add('hidden');
  state.pickerConfig = null;
}

document.getElementById('picker-filter-input').addEventListener('input', (e) => renderPickerOptions(e.target.value));
document.getElementById('picker-close-btn').addEventListener('click', closePickerModal);
document.getElementById('picker-clear-selection').addEventListener('click', () => {
  if (!state.pickerConfig) return;
  state.pickerConfig.selectedSet.clear();
  if (!state.pickerConfig.multi) {
    state.pickerConfig.onSelect(null);
    closePickerModal();
  } else {
    renderPickerOptions(document.getElementById('picker-filter-input').value);
  }
});
document.getElementById('picker-apply-btn').addEventListener('click', () => {
  if (!state.pickerConfig) return;
  if (state.pickerConfig.multi) {
    state.pickerConfig.onSelect(Array.from(state.pickerConfig.selectedSet));
  } else {
    const first = Array.from(state.pickerConfig.selectedSet)[0] || null;
    state.pickerConfig.onSelect(first);
  }
  closePickerModal();
});

/* ---------------- VIEW 2: COLLECTION & GUID RULE EDITOR ---------------- */
function populateEditorCollectionSwitcher() {
  const sel = document.getElementById('editor-collection-switcher');
  sel.innerHTML = state.collections
    .map((c) => `<option value="${escapeHtml(c.collection_id)}">${escapeHtml(c.collection_id)} — ${escapeHtml(c.title)}</option>`)
    .join('');
}

document.getElementById('editor-collection-switcher').addEventListener('change', (e) => {
  loadCollectionIntoEditor(e.target.value);
});

document.getElementById('btn-editor-fresh').addEventListener('click', initBlankCollectionInEditor);

function loadCollectionIntoEditor(collectionId) {
  const found = state.collections.find((c) => c.collection_id === collectionId);
  if (!found) return;
  state.originalEditingCollection = JSON.parse(JSON.stringify(found));
  state.editingCollection = JSON.parse(JSON.stringify(found));
  document.getElementById('editor-collection-switcher').value = collectionId;
  document.getElementById('editor-heading').textContent = `Edit Collection ${found.collection_id}`;
  syncEditorDomFromState();
}

function initBlankCollectionInEditor() {
  const nextNum = String(state.collections.length + 1).padStart(3, '0');
  state.originalEditingCollection = null;
  state.editingCollection = {
    collection_id: `COL-${nextNum}`,
    title: 'Suspicious Service Principal Credential Addition',
    description: 'Detects addition of new client secrets or certificate credentials to privileged enterprise service principals.',
    analyst_instructions: '1. Verify owner of initiating principal.\n2. Confirm change ticket for app registration.\n3. Revoke key credential if unauthorized.',
    cron_pattern: '*/15 * * * *',
    start_time: '-20m',
    end_time: '-5m',
    category: 'Persistence (TA0003)',
    techniques: ['T1098 - Account Manipulation'],
    priority: 'High',
    extensions: {},
    rules: [
      {
        rule_id: generateGuid(),
        suffix: 'App Registration Secret Added [Sentinel]',
        rule_type: 'Sentinel',
        data_source: 'Entra ID Sign-In & Audit Logs',
        result_mode: 'test',
        priority_override: null,
        released: false,
        has_run_active: false,
        query: 'AuditLogs\n| where OperationName has "Add service principal credentials"\n| project TimeGenerated, InitiatedBy, TargetResources',
        extensions: {},
      },
    ],
  };
  document.getElementById('editor-heading').textContent = `New Collection (${state.editingCollection.collection_id})`;
  syncEditorDomFromState();
}

function syncEditorDomFromState() {
  const col = state.editingCollection;
  if (!col) return;
  document.getElementById('ed-collection-id').value = col.collection_id;
  document.getElementById('ed-title').value = col.title;
  document.getElementById('ed-cron').value = col.cron_pattern;
  document.getElementById('ed-start-time').value = col.start_time;
  document.getElementById('ed-end-time').value = col.end_time;
  document.getElementById('ed-description').value = col.description;
  document.getElementById('ed-instructions').value = col.analyst_instructions;

  document.getElementById('picker-category').innerHTML = `<span>${escapeHtml(col.category || 'Select Category...')}</span><span>&#9662;</span>`;
  document.getElementById('picker-priority').innerHTML = `<span>${escapeHtml(col.priority || 'Select Priority...')}</span><span>&#9662;</span>`;
  const techText = col.techniques?.length ? col.techniques.join('; ') : 'Select ATT&CK Techniques...';
  document.getElementById('picker-techniques').innerHTML = `<span style="overflow:hidden; text-overflow:ellipsis;">${escapeHtml(techText)}</span><span>&#9662;</span>`;

  renderEditorRuleCards();
  refreshLiveLintAndUrls();
}

function renderEditorRuleCards() {
  const container = document.getElementById('editor-rules-container');
  const rules = state.editingCollection.rules || [];
  container.innerHTML = rules
    .map(
      (rule, idx) => `
      <div style="border:1px solid var(--border-strong); border-radius:var(--radius-md); padding:0.85rem; background:var(--bg-surface);">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.65rem; flex-wrap:wrap; gap:0.4rem;">
          <div style="display:flex; align-items:center; gap:0.5rem;">
            <strong class="mono" style="font-size:12px;">${escapeHtml(rule.rule_id || 'NEW-GUID')}</strong>
            <span class="badge ${rule.released ? 'mode-correlate' : 'mode-test'}">${rule.released ? 'Released' : 'New Rule (Manager Gate)'}</span>
          </div>
          <div style="display:flex; gap:0.35rem;">
            <button class="btn btn-sm" type="button" data-regen-guid="${idx}">New GUID</button>
            ${rules.length > 1 ? `<button class="btn btn-sm btn-danger" type="button" data-rm-rule="${idx}">Remove</button>` : ''}
          </div>
        </div>

        <div class="form-grid-2" style="margin-bottom:0.65rem;">
          <div class="field-group">
            <label class="field-label">Rule ID (UUIDv4 GUID)</label>
            <input class="input mono" type="text" data-rule-idx="${idx}" data-rule-field="rule_id" value="${escapeHtml(rule.rule_id)}" />
          </div>
          <div class="field-group">
            <label class="field-label">Alert Name Suffix (appended to Collection Title)</label>
            <input class="input" type="text" data-rule-idx="${idx}" data-rule-field="suffix" value="${escapeHtml(rule.suffix)}" />
          </div>
        </div>

        <div class="form-grid-2" style="margin-bottom:0.65rem;">
          <div class="field-group">
            <span class="field-label">Rule Type (Backend) <em>Approved List</em></span>
            <button class="picker-trigger" type="button" data-rule-picker="rule_type" data-rule-idx="${idx}">
              <span>${escapeHtml(rule.rule_type)}</span><span>&#9662;</span>
            </button>
          </div>
          <div class="field-group">
            <span class="field-label">Data Source <em>Approved List</em></span>
            <button class="picker-trigger" type="button" data-rule-picker="data_source" data-rule-idx="${idx}">
              <span>${escapeHtml(rule.data_source)}</span><span>&#9662;</span>
            </button>
          </div>
        </div>

        <div class="form-grid-2" style="margin-bottom:0.65rem;">
          <div class="field-group">
            <span class="field-label">Result Mode <em>Approved List</em></span>
            <button class="picker-trigger" type="button" data-rule-picker="result_mode" data-rule-idx="${idx}">
              <span class="badge mode-${escapeHtml(rule.result_mode)}">${escapeHtml(rule.result_mode)}</span><span>&#9662;</span>
            </button>
          </div>
          <div class="field-group">
            <span class="field-label">Priority Override <em>Approved List</em></span>
            <button class="picker-trigger" type="button" data-rule-picker="priority_override" data-rule-idx="${idx}">
              <span>${escapeHtml(rule.priority_override || `Inherit (${state.editingCollection.priority})`)}</span><span>&#9662;</span>
            </button>
          </div>
        </div>

        <div class="field-group">
          <label class="field-label">Detection Query / Sigma YAML</label>
          <textarea class="textarea mono" rows="5" data-rule-idx="${idx}" data-rule-field="query">${escapeHtml(rule.query)}</textarea>
        </div>
      </div>
    `
    )
    .join('');

  container.querySelectorAll('[data-rule-field]').forEach((inp) => {
    inp.addEventListener('input', () => {
      const idx = Number(inp.dataset.ruleIdx);
      const field = inp.dataset.ruleField;
      state.editingCollection.rules[idx][field] = inp.value;
      refreshLiveLintAndUrls();
    });
  });

  container.querySelectorAll('[data-regen-guid]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.dataset.regenGuid);
      state.editingCollection.rules[idx].rule_id = generateGuid();
      state.editingCollection.rules[idx].released = false;
      renderEditorRuleCards();
      refreshLiveLintAndUrls();
    });
  });

  container.querySelectorAll('[data-rm-rule]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.editingCollection.rules.splice(Number(btn.dataset.rmRule), 1);
      renderEditorRuleCards();
      refreshLiveLintAndUrls();
    });
  });

  container.querySelectorAll('[data-rule-picker]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.dataset.ruleIdx);
      const field = btn.dataset.rulePicker;
      const rule = state.editingCollection.rules[idx];
      const mapKey = {
        rule_type: ['Select Rule Type (Backend Platform)', state.taxonomies.rule_types, null],
        data_source: ['Select Approved Data Source', state.taxonomies.data_sources, null],
        result_mode: ['Select Result Mode', state.taxonomies.result_modes, null],
        priority_override: ['Select Priority Override', state.taxonomies.priorities, `Inherit Collection Priority (${state.editingCollection.priority})`],
      }[field];

      openApprovedPicker({
        title: mapKey[0],
        items: mapKey[1] || [],
        multi: false,
        currentValue: rule[field],
        allowEmptyLabel: mapKey[2],
        onSelect: (val) => {
          rule[field] = val;
          renderEditorRuleCards();
          refreshLiveLintAndUrls();
        },
      });
    });
  });
}

['ed-collection-id', 'ed-title', 'ed-cron', 'ed-start-time', 'ed-end-time', 'ed-description', 'ed-instructions'].forEach((id) => {
  document.getElementById(id).addEventListener('input', () => {
    if (!state.editingCollection) return;
    state.editingCollection.collection_id = document.getElementById('ed-collection-id').value;
    state.editingCollection.title = document.getElementById('ed-title').value;
    state.editingCollection.cron_pattern = document.getElementById('ed-cron').value;
    state.editingCollection.start_time = document.getElementById('ed-start-time').value;
    state.editingCollection.end_time = document.getElementById('ed-end-time').value;
    state.editingCollection.description = document.getElementById('ed-description').value;
    state.editingCollection.analyst_instructions = document.getElementById('ed-instructions').value;
    refreshLiveLintAndUrls();
  });
});

document.querySelectorAll('[data-set-cron]').forEach((b) => {
  b.addEventListener('click', () => {
    document.getElementById('ed-cron').value = b.dataset.setCron;
    state.editingCollection.cron_pattern = b.dataset.setCron;
    refreshLiveLintAndUrls();
  });
});
document.querySelectorAll('[data-set-start]').forEach((b) => {
  b.addEventListener('click', () => {
    document.getElementById('ed-start-time').value = b.dataset.setStart;
    state.editingCollection.start_time = b.dataset.setStart;
    refreshLiveLintAndUrls();
  });
});
document.querySelectorAll('[data-set-end]').forEach((b) => {
  b.addEventListener('click', () => {
    document.getElementById('ed-end-time').value = b.dataset.setEnd;
    state.editingCollection.end_time = b.dataset.setEnd;
    refreshLiveLintAndUrls();
  });
});

document.getElementById('picker-category').addEventListener('click', () => {
  openApprovedPicker({
    title: 'Select Approved Category (ATT&CK Tactic)',
    items: state.taxonomies.categories || [],
    currentValue: state.editingCollection.category,
    onSelect: (val) => {
      if (val) state.editingCollection.category = val;
      syncEditorDomFromState();
    },
  });
});

document.getElementById('picker-priority').addEventListener('click', () => {
  openApprovedPicker({
    title: 'Select Collection Priority',
    items: state.taxonomies.priorities || [],
    currentValue: state.editingCollection.priority,
    onSelect: (val) => {
      if (val) state.editingCollection.priority = val;
      syncEditorDomFromState();
    },
  });
});

document.getElementById('picker-techniques').addEventListener('click', () => {
  openApprovedPicker({
    title: 'Select ATT&CK Techniques (Type to Filter, Multi-Select)',
    items: state.taxonomies.techniques || [],
    multi: true,
    currentValue: state.editingCollection.techniques,
    onSelect: (vals) => {
      state.editingCollection.techniques = vals;
      syncEditorDomFromState();
    },
  });
});

document.getElementById('btn-add-rule-card').addEventListener('click', () => {
  const col = state.editingCollection;
  const idx = (col.rules?.length || 0) + 1;
  col.rules.push({
    rule_id: generateGuid(),
    suffix: `Platform Variant ${idx}`,
    rule_type: 'Splunk',
    data_source: 'Sysmon Operational (Windows)',
    result_mode: 'test',
    priority_override: null,
    released: false,
    has_run_active: false,
    query: 'index=win_sysmon EventCode=1 | head 20',
    extensions: {},
  });
  renderEditorRuleCards();
  refreshLiveLintAndUrls();
});

function refreshLiveLintAndUrls() {
  const report = runClientLint(state.editingCollection);
  renderLiveLintReport(report);

  const built = buildGithubUrlsClient(state.originalEditingCollection, state.editingCollection);
  const gateEl = document.getElementById('live-approval-preview');
  if (!built.gate.role) {
    gateEl.className = 'lint-card lint-ok';
    gateEl.innerHTML = `<strong>Conditional Policy: Direct Auto-Merge</strong><div style="font-size:12px; margin-top:2px;">Existing rule edit — CI auto-merges without peer review once lint passes.</div>`;
  } else {
    gateEl.className = 'lint-card lint-warn';
    const badge = built.gate.role === 'manager' ? 'Conditional Policy: Manager Approval Required' : 'Conditional Policy: Peer Approval Required';
    gateEl.innerHTML = `<strong>${badge}</strong><ul style="margin:4px 0 0 16px; padding:0; font-size:12px;">${built.gate.reasons
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join('')}</ul>`;
  }

  const issueBtn = document.getElementById('btn-gh-proposal-url');
  const forkBtn = document.getElementById('btn-gh-web-fork-url');
  if (report.valid) {
    issueBtn.href = built.issueUrl;
    forkBtn.href = built.webForkUrl;
    issueBtn.style.pointerEvents = 'auto';
    issueBtn.style.opacity = '1';
    forkBtn.style.pointerEvents = 'auto';
    forkBtn.style.opacity = '1';
  } else {
    issueBtn.href = '#';
    forkBtn.href = '#';
    issueBtn.style.pointerEvents = 'none';
    issueBtn.style.opacity = '0.45';
    forkBtn.style.pointerEvents = 'none';
    forkBtn.style.opacity = '0.45';
  }
}

function renderLiveLintReport(report) {
  const summaryEl = document.getElementById('live-lint-summary');
  const listEl = document.getElementById('live-lint-issues');
  if (report.error_count > 0) {
    summaryEl.className = 'lint-card lint-err';
    summaryEl.innerHTML = `<strong>Pre-CI Blocked: ${report.error_count} Syntax Error(s)</strong> (${report.warning_count} warning(s))`;
  } else if (report.warning_count > 0) {
    summaryEl.className = 'lint-card lint-warn';
    summaryEl.innerHTML = `<strong>Pre-CI Valid with ${report.warning_count} Warning(s)</strong>`;
  } else {
    summaryEl.className = 'lint-card lint-ok';
    summaryEl.innerHTML = `<strong>All Pre-CI GUID, Syntax &amp; Window Checks Passed</strong>`;
  }

  listEl.innerHTML = (report.issues || [])
    .map(
      (iss) => `
      <div class="lint-card ${iss.severity === 'error' ? 'lint-err' : 'lint-warn'}" style="margin:0; padding:0.55rem 0.75rem;">
        <div class="mono" style="font-size:11px; font-weight:700;">[${escapeHtml(iss.severity.toUpperCase())}] ${escapeHtml(iss.rule_code)} &middot; ${escapeHtml(iss.field)}</div>
        <div style="font-size:12px; margin-top:2px;">${escapeHtml(iss.message)}</div>
      </div>
    `
    )
    .join('');
}

document.getElementById('btn-copy-yaml').addEventListener('click', () => {
  const built = buildGithubUrlsClient(state.originalEditingCollection, state.editingCollection);
  navigator.clipboard?.writeText(built.yamlText);
  showToast('Copied validated Collection YAML to clipboard.');
});

document.getElementById('btn-save-local').addEventListener('click', async () => {
  const report = runClientLint(state.editingCollection);
  if (!report.valid) {
    showToast(`Fix ${report.error_count} syntax error(s) before applying.`);
    return;
  }

  if (!state.staticMode) {
    try {
      const res = await apiFetch('/api/collections', {
        method: 'POST',
        body: JSON.stringify({ collection: state.editingCollection }),
      });
      await bootstrap();
      if (res.outcome === 'queued_for_github_review') {
        showToast(`Added ${res.proposal.proposal_id} to Pending GitHub Review Queue (${res.required_role.toUpperCase()}).`);
        renderReviewQueueModal();
        document.getElementById('review-queue-modal').classList.remove('hidden');
      } else {
        loadCollectionIntoEditor(res.collection.collection_id);
        showToast(`Saved ${res.collection.collection_id} directly (no review required).`);
      }
      return;
    } catch (_) {}
  }

  const built = buildGithubUrlsClient(state.originalEditingCollection, state.editingCollection);
  if (built.gate.role) {
    const newId = `PR-${Math.floor(104 + Math.random() * 800)}`;
    state.proposals.unshift({
      proposal_id: newId,
      collection_id: state.editingCollection.collection_id,
      action_summary: `${built.gate.role === 'manager' ? 'New rule release' : 'Mode transition'} in ${state.editingCollection.collection_id}`,
      required_role: built.gate.role,
      trigger_reasons: built.gate.reasons,
      submitted_by: 'demo.user',
      github_pr_url: built.issueUrl,
    });
    updateBadges();
    renderReviewQueueModal();
    document.getElementById('review-queue-modal').classList.remove('hidden');
    showToast(`Queued ${newId} (${built.gate.role.toUpperCase()} review) — click Review on GitHub to open.`);
  } else {
    const clone = JSON.parse(JSON.stringify(state.editingCollection));
    (clone.rules || []).forEach((r) => {
      r.released = true;
      if (ACTIVE_MODES.has(r.result_mode)) r.has_run_active = true;
    });
    const idx = state.collections.findIndex((c) => c.collection_id === clone.collection_id);
    if (idx >= 0) state.collections[idx] = clone;
    else state.collections.push(clone);
    populateEditorCollectionSwitcher();
    populatePipelineRuleDropdown();
    loadCollectionIntoEditor(clone.collection_id);
    refreshJoinedRulesView();
    showToast(`Applied ${clone.collection_id} directly (auto-merge path).`);
  }
});

/* ---------------- EXPORT MODAL ---------------- */
function buildClientExportText() {
  const fmt = document.getElementById('export-format-select').value;
  const scope = document.getElementById('export-scope-select').value;
  const all = getAllJoinedRules();
  const rows = scope === 'all' ? all : filterJoinedRows(all);
  const cols = state.columns.map((c) => c.key).filter((k) => state.exportSelectedCols.has(k));

  if (fmt === 'json') {
    return JSON.stringify(
      rows.map((r) => {
        const obj = {};
        cols.forEach((k) => (obj[k] = r[k]));
        return obj;
      }),
      null,
      2
    );
  }
  const csvEsc = (v) => `"${String(Array.isArray(v) ? v.join('; ') : (v ?? '')).replace(/"/g, '""')}"`;
  const lines = [cols.join(',')];
  rows.forEach((r) => lines.push(cols.map((k) => csvEsc(r[k])).join(',')));
  return lines.join('\n');
}

document.getElementById('btn-open-export').addEventListener('click', () => {
  renderExportColumnsChecklist();
  document.getElementById('export-modal').classList.remove('hidden');
});
document.getElementById('export-close-btn').addEventListener('click', () => {
  document.getElementById('export-modal').classList.add('hidden');
});

function renderExportColumnsChecklist() {
  const grid = document.getElementById('export-columns-grid');
  grid.innerHTML = state.columns
    .map(
      (c) => `
      <label style="display:flex; align-items:center; gap:0.4rem; font-size:12px; cursor:pointer;">
        <input type="checkbox" data-exp-col="${escapeHtml(c.key)}" ${state.exportSelectedCols.has(c.key) ? 'checked' : ''} />
        <span>${escapeHtml(c.label)}</span>
      </label>
    `
    )
    .join('');
  grid.querySelectorAll('[data-exp-col]').forEach((cb) => {
    cb.addEventListener('change', () => {
      if (cb.checked) state.exportSelectedCols.add(cb.dataset.expCol);
      else state.exportSelectedCols.delete(cb.dataset.expCol);
    });
  });
}

document.getElementById('export-cols-all').addEventListener('click', () => {
  state.exportSelectedCols = new Set(state.columns.map((c) => c.key));
  renderExportColumnsChecklist();
});
document.getElementById('export-cols-core').addEventListener('click', () => {
  state.exportSelectedCols = new Set([
    'rule_id',
    'collection_id',
    'computed_alert_name',
    'rule_type',
    'result_mode',
    'effective_priority',
    'data_source',
    'category',
    'techniques',
  ]);
  renderExportColumnsChecklist();
});

document.getElementById('btn-copy-export').addEventListener('click', () => {
  navigator.clipboard?.writeText(buildClientExportText());
  showToast('Copied flat joined export to clipboard.');
});

document.getElementById('btn-download-export').addEventListener('click', () => {
  const fmt = document.getElementById('export-format-select').value;
  const text = buildClientExportText();
  const blob = new Blob([text], { type: fmt === 'csv' ? 'text/csv' : 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `lode_detections_export.${fmt}`;
  a.click();
  URL.revokeObjectURL(url);
  document.getElementById('export-modal').classList.add('hidden');
  showToast(`Downloaded joined export (${state.exportSelectedCols.size} columns).`);
});

/* ---------------- VIEW 3: EXTENSIBLE LINT ENGINE & OCSF PIPELINE ---------------- */
function populatePipelineRuleDropdown() {
  const sel = document.getElementById('pipeline-rule-select');
  const rows = [];
  state.collections.forEach((c) => {
    (c.rules || []).forEach((r) => {
      rows.push(
        `<option value="${escapeHtml(r.rule_id)}">${escapeHtml(r.rule_id.slice(0, 8))}... (${escapeHtml(r.rule_type)} &middot; ${escapeHtml(r.result_mode)}) — ${escapeHtml(c.title)}</option>`
      );
    });
  });
  sel.innerHTML = rows.join('');
}

function compileSigmaClient(query, dest) {
  const terms = (query.match(/'([^']+)'/g) || []).map((s) => s.replace(/'/g, ''));
  if (dest === 'XSIAM') {
    return `dataset = xdr_data\n| filter action_process_image_command_line ~= "(?i)${terms.join('|') || 'suspicious'}"\n| fields _time, agent_hostname, actor_primary_username, action_process_image_command_line`;
  }
  if (dest === 'Sentinel') {
    return `DeviceProcessEvents\n| where ProcessCommandLine has_any (${terms.map((t) => `"${t}"`).join(', ') || '"*"'})\n| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine`;
  }
  if (dest === 'Elastic') {
    return `FROM logs-endpoint*\n| WHERE ${terms.map((t) => `process.command_line LIKE "*${t}*"`).join(' AND ') || 'TRUE'}`;
  }
  return `index=win_events (${terms.map((t) => `CommandLine="*${t}*"`).join(' OR ') || '*'})\n| table _time, Computer, SourceUser, CommandLine`;
}

function simulatePipelineClient(ruleId, targetBackend) {
  const r = getAllJoinedRules().find((x) => x.rule_id === ruleId) || getAllJoinedRules()[0];
  if (!r) return null;
  if (r.result_mode === 'disabled') {
    return { skipped: true, reason: `Rule ${r.rule_id} has result_mode='disabled' (inactive).` };
  }
  const dest = r.rule_type === 'Sigma' ? targetBackend || 'Splunk' : r.rule_type;
  const compiled = r.rule_type === 'Sigma' ? compileSigmaClient(r.query, dest) : r.query;
  const rawSamples = {
    Splunk: { _time: '2026-12-22T13:20:00Z', Computer: 'WKSTN-FIN-042.corp.local', SourceUser: 'CORP\\j.martinez', SourceImage: 'C:\\Windows\\System32\\rundll32.exe', src_ip: '10.42.18.91' },
    XSIAM: { _time: '2026-12-22T13:20:00Z', agent_hostname: 'SRV-APP-19.corp.local', actor_primary_username: 'svc_deploy', action_process_image_command_line: 'powershell.exe -enc SQBFAFgA...', agent_ip_addresses: '10.88.4.19' },
    Sentinel: { TimeGenerated: '2026-12-22T13:20:00Z', DeviceName: 'ENTRA-TENANT-PROD', InitiatedByUser: 'm.patel@corp.example', IpAddress: '185.220.101.34' },
    Elastic: { '@timestamp': '2026-12-22T13:20:00Z', 'host.name': 'WKSTN-ENG-104', 'user.name': 'd.kim', 'source.ip': '10.20.30.104' },
  };
  const raw = rawSamples[dest] || rawSamples.Splunk;
  const sevMap = { Critical: [5, 'Critical'], High: [4, 'High'], Medium: [3, 'Medium'], Low: [2, 'Low'] }[r.effective_priority] || [3, 'Medium'];
  const ocsf = [
    {
      class_uid: 2004,
      class_name: 'Detection Finding',
      severity_id: sevMap[0],
      severity: sevMap[1],
      finding_info: {
        title: r.computed_alert_name,
        analytic: { uid: r.rule_id, category: r.category },
        attacks: r.techniques,
      },
      evidences: [
        {
          device: { hostname: raw.Computer || raw.agent_hostname || raw.DeviceName || raw['host.name'] },
          actor: { user: { name: raw.SourceUser || raw.actor_primary_username || raw.InitiatedByUser || raw['user.name'] } },
          src_endpoint: { ip: raw.src_ip || raw.agent_ip_addresses || raw.IpAddress || raw['source.ip'] },
        },
      ],
    },
  ];
  const handlers = {
    alert: { handler: 'soar_case_incident_creator', result_mode: 'alert', soar_action: 'CREATE_INCIDENT', notify_soc_triage: true, case_title: r.computed_alert_name, priority: r.effective_priority },
    correlate: { handler: 'soar_risk_correlation_emitter', result_mode: 'correlate', soar_action: 'APPEND_RISK_SIGNAL', notify_soc_triage: false, signal_name: r.computed_alert_name },
    context: { handler: 'soar_entity_context_enricher', result_mode: 'context', soar_action: 'ATTACH_ENTITY_TIMELINE_NOTE', retention_hours: 72 },
    forensic: { handler: 'forensic_cold_storage_archiver', result_mode: 'forensic', soar_action: 'ARCHIVE_FORENSIC_ARTIFACT', retention_days: 365 },
    test: { handler: 'qa_shadow_tuning_sink', result_mode: 'test', soar_action: 'SUPPRESS_CASE_LOG_TELEMETRY', candidate_alert: r.computed_alert_name },
  };
  return {
    skipped: false,
    destination_backend: dest,
    converted_from_sigma: r.rule_type === 'Sigma',
    compiled_query: compiled,
    job: { detail: `Job completed cleanly (1 raw record, window ${r.start_time} -> ${r.end_time})`, raw_events: [raw] },
    ocsf_findings: ocsf,
    mode_handler_result: handlers[r.result_mode],
  };
}

async function runPipelineSimulation() {
  const ruleId = document.getElementById('pipeline-rule-select').value;
  const targetBackend = document.getElementById('pipeline-sigma-target').value || null;
  const out = document.getElementById('pipeline-output-body');
  let res = null;

  if (!state.staticMode) {
    try {
      res = await apiFetch(`/api/execute/${encodeURIComponent(ruleId)}`, {
        method: 'POST',
        body: JSON.stringify({ target_backend: targetBackend }),
      });
    } catch (_) {}
  }
  if (!res) {
    res = simulatePipelineClient(ruleId, targetBackend);
  }
  if (!res) return;

  if (res.skipped) {
    out.innerHTML = `<div class="lint-card lint-warn"><strong>Skipped Execution:</strong> ${escapeHtml(res.reason)}</div>`;
    return;
  }

  out.innerHTML = `
    <div class="form-grid-2">
      <div>
        <h4 style="margin:0 0 0.4rem;">1. Compiled Query (${escapeHtml(res.destination_backend)}${res.converted_from_sigma ? ' — Converted from Sigma' : ''})</h4>
        <pre class="code-pre">${escapeHtml(res.compiled_query)}</pre>
        <h4 style="margin:0.85rem 0 0.4rem;">2. SIEM Job Verification (${escapeHtml(res.job.detail)})</h4>
        <pre class="code-pre">${escapeHtml(JSON.stringify(res.job.raw_events, null, 2))}</pre>
      </div>
      <div>
        <h4 style="margin:0 0 0.4rem;">3. Unified OCSF v1.1 Detection Finding (class_uid: 2004)</h4>
        <pre class="code-pre">${escapeHtml(JSON.stringify(res.ocsf_findings, null, 2))}</pre>
        <h4 style="margin:0.85rem 0 0.4rem;">4. Result-Mode SOAR Output Script (<code>${escapeHtml(res.mode_handler_result.handler)}</code>)</h4>
        <pre class="code-pre">${escapeHtml(JSON.stringify(res.mode_handler_result, null, 2))}</pre>
      </div>
    </div>
  `;
}

document.getElementById('btn-run-pipeline').addEventListener('click', runPipelineSimulation);

document.getElementById('btn-register-custom-lint').addEventListener('click', () => {
  const code = document.getElementById('custom-lint-code').value.trim() || 'CUSTOM-SYNTAX';
  const sev = document.getElementById('custom-lint-sev').value;
  const pattern = document.getElementById('custom-lint-regex').value.trim();
  const msg = document.getElementById('custom-lint-msg').value.trim() || 'Custom syntax rule triggered.';
  if (!pattern) return;
  let regex;
  try {
    regex = new RegExp(pattern, 'i');
  } catch (_) {
    showToast('Invalid regular expression.');
    return;
  }
  state.customLintRules.push({
    code,
    name: `Custom Query Syntax Check (${pattern})`,
    default_severity: sev,
    description: msg,
    regex,
  });
  renderLintRulesDirectory();
  refreshLiveLintAndUrls();
  showToast(`Registered custom syntax rule ${code}.`);
});

function renderLintRulesDirectory() {
  const el = document.getElementById('lint-rules-directory');
  const combined = [...state.builtinLintMeta, ...state.customLintRules];
  el.innerHTML = `
    <div class="form-grid-2">
      ${combined
        .map(
          (r) => `
        <div style="border:1px solid var(--border-subtle); border-radius:var(--radius-sm); padding:0.75rem;">
          <div style="display:flex; justify-content:space-between; align-items:center;">
            <strong class="mono">${escapeHtml(r.code)}</strong>
            <span class="badge ${r.default_severity === 'error' ? 'mode-alert' : 'mode-test'}">${escapeHtml(r.default_severity)}</span>
          </div>
          <div style="font-weight:600; margin-top:0.25rem;">${escapeHtml(r.name)}</div>
          <div style="font-size:12px; color:var(--text-secondary); margin-top:0.2rem;">${escapeHtml(r.description)}</div>
        </div>
      `
        )
        .join('')}
    </div>
  `;
}

bootstrap().then(() => runPipelineSimulation());
