/* LODE Universal Frontend Controller
 * Runs seamlessly in TWO modes:
 * 1) Connected API Mode (`lode serve` FastAPI backend on /api/*)
 * 2) Zero-Backend Static / GitHub Pages Mode (`docs/index.html` inside keepwatch/LODE)
 */

const GUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const ACTIVE_MODES = new Set(['alert', 'correlate', 'context', 'forensic']);
const MAX_URL_QUERY_CHARS = 6500;
const NEW_COLLECTION_OPTION = '__new__';

const state = {
  staticMode: Boolean(window.__LODE_STATIC_BUNDLE__),
  githubRepo: 'keepwatch/LODE',
  taxonomies: {},
  originalTaxonomies: {},
  governance: {
    solo_testing_mode: {
      enabled: true,
      active_role_for_keepwatch: 'manager',
      allow_proposer_self_approval: true,
    },
    managers: ['keepwatch'],
    peers: ['keepwatch'],
    auto_merge_direct_edits: true,
  },
  originalGovernance: null,
  taxonomiesDirty: false,
  governanceDirty: false,
  activeTaxSection: 'categories',
  techSearchFilter: '',
  columns: [],
  collections: [],
  liveGithubPrs: [],
  prsLastFetched: null,
  prsFetchError: null,
  builtinLintMeta: [],
  searchQuery: '',
  fieldFilters: {},
  editingCollection: null,
  originalEditingCollection: null,
  isNewCollection: false,
  activeTab: 'library',
  pickerConfig: null,
  exportSelectedCols: new Set(),
};

function deepClone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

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
  showToast._timer = setTimeout(() => el.classList.add('hidden'), 3800);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function copyText(text, label = 'Copied to clipboard.') {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    navigator.clipboard.writeText(text).then(() => showToast(label)).catch(() => showToast(label));
  } else {
    showToast(label);
  }
}

/* ---------------- DIRTY STATE TRACKING & UNSAVED WARNING BANNER ---------------- */
function isEditorDirty() {
  if (!state.editingCollection) return false;
  if (state.isNewCollection) {
    const c = state.editingCollection;
    return Boolean(
      (c.title || '').trim() ||
      (c.description || '').trim() ||
      (c.analyst_instructions || '').trim() ||
      (c.category || '').trim() ||
      (c.techniques || []).length > 0 ||
      (c.rules || []).length > 0 ||
      c.cron_pattern !== '0 * * * *' ||
      c.start_time !== '-75m' ||
      c.end_time !== '-15m' ||
      c.priority !== 'Medium'
    );
  }
  if (!state.originalEditingCollection) return false;
  return JSON.stringify(state.editingCollection) !== JSON.stringify(state.originalEditingCollection);
}

function hasAnyUnsavedChanges() {
  return isEditorDirty() || state.taxonomiesDirty || state.governanceDirty;
}

function updateDirtyBanner() {
  const edDirty = isEditorDirty();
  const taxDirty = state.taxonomiesDirty || state.governanceDirty;
  const anyDirty = edDirty || taxDirty;

  document.getElementById('editor-dirty-dot').classList.toggle('hidden', !edDirty);
  document.getElementById('taxonomy-dirty-dot').classList.toggle('hidden', !taxDirty);

  const banner = document.getElementById('unsaved-warning-banner');
  banner.classList.toggle('hidden', !anyDirty);
  if (!anyDirty) return;

  const parts = [];
  if (edDirty) {
    const target = state.isNewCollection
      ? 'new collection draft'
      : `collection ${state.editingCollection.collection_id}`;
    parts.push(target);
  }
  if (taxDirty) {
    parts.push('field lists / settings');
  }
  document.getElementById('unsaved-warning-text').innerHTML =
    `<strong>Change in Progress (Unsaved)</strong> — Your edits to ${escapeHtml(parts.join(' and '))} are not saved until you propose the change to GitHub.`;
}

function confirmDiscardIfEditorDirty() {
  if (!isEditorDirty()) return true;
  return window.confirm(
    'You have unsaved changes in the Collection & Rule Editor. Discard those in-progress edits?'
  );
}

window.addEventListener('beforeunload', (e) => {
  if (hasAnyUnsavedChanges()) {
    e.preventDefault();
    e.returnValue = '';
  }
});

document.getElementById('btn-return-to-draft').addEventListener('click', () => {
  if (isEditorDirty()) switchTab('editor');
  else if (state.taxonomiesDirty || state.governanceDirty) switchTab('taxonomies');
});

document.getElementById('btn-discard-draft').addEventListener('click', () => {
  if (!window.confirm('Discard all unsaved in-progress edits and restore saved repository state?')) {
    return;
  }
  if (isEditorDirty()) {
    if (state.isNewCollection) {
      if (state.collections.length > 0) loadCollectionIntoEditor(state.collections[0].collection_id, true);
      else initBlankCollectionInEditor(true);
    } else if (state.originalEditingCollection) {
      state.editingCollection = deepClone(state.originalEditingCollection);
      syncEditorDomFromState();
    }
  }
  if (state.taxonomiesDirty) {
    state.taxonomies = deepClone(state.originalTaxonomies);
    state.taxonomiesDirty = false;
  }
  if (state.governanceDirty) {
    state.governance = deepClone(state.originalGovernance);
    state.governanceDirty = false;
  }
  renderTaxonomiesPanel();
  syncEditorDomFromState();
  populatePipelineSigmaTargets();
  updateDirtyBanner();
  showToast('Discarded unsaved edits.');
});

/* ---------------- CLIENT-SIDE PRE-CI LINTER ---------------- */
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

function getTaxonomySet(key) {
  return new Set((state.taxonomies[key] || []).map((it) => it.value));
}

function runClientLint(col) {
  const issues = [];
  if (!GUID_RE.test(col.collection_id || '')) {
    issues.push({
      rule_code: 'SYNTAX-ID-REQUIRED',
      severity: 'error',
      field: 'collection_id',
      target_id: col.collection_id,
      message: `collection_id '${col.collection_id}' must be a valid GUID/UUID.`,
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
  if ((col.rules || []).length === 0) {
    issues.push({
      rule_code: 'SYNTAX-ID-REQUIRED',
      severity: 'warning',
      field: 'rules',
      target_id: col.collection_id,
      message: 'Collection currently has no platform rules.',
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
        message: `Rule ID '${r.rule_id}' must be a valid GUID/UUID.`,
      });
    }
    if (localIds.has(r.rule_id) || otherRuleIds.has(r.rule_id)) {
      issues.push({
        rule_code: 'SYNTAX-ID-REQUIRED',
        severity: 'error',
        field: 'rule_id',
        target_id: r.rule_id,
        message: `Duplicate rule_id '${r.rule_id}' detected across the detection library.`,
      });
    }
    localIds.add(r.rule_id);
  });

  // Schedule syntax & lookback compatibility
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
      message: `Invalid start_time '${col.start_time}'. Expected relative offset like '-75m', '-1h', or '-7d'.`,
    });
  }
  if (eMin === null) {
    issues.push({
      rule_code: 'SYNTAX-SCHEDULE',
      severity: 'error',
      field: 'end_time',
      target_id: col.collection_id,
      message: `Invalid end_time '${col.end_time}'. Expected 'now' or relative offset like '-15m'.`,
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

  // Taxonomy validation
  const catSet = getTaxonomySet('categories');
  const prioSet = getTaxonomySet('priorities');
  const techSet = getTaxonomySet('techniques');
  const rtSet = getTaxonomySet('rule_types');
  const dsSet = getTaxonomySet('data_sources');
  const rmSet = getTaxonomySet('result_modes');

  if (catSet.size && !catSet.has(col.category)) {
    issues.push({
      rule_code: 'SYNTAX-TAXONOMY',
      severity: 'error',
      field: 'category',
      target_id: col.collection_id,
      message: `Category '${col.category || '(empty)'}' is not in detections/taxonomies.yaml.`,
    });
  }
  if (prioSet.size && !prioSet.has(col.priority)) {
    issues.push({
      rule_code: 'SYNTAX-TAXONOMY',
      severity: 'error',
      field: 'priority',
      target_id: col.collection_id,
      message: `Priority '${col.priority || '(empty)'}' is not in detections/taxonomies.yaml.`,
    });
  }
  (col.techniques || []).forEach((t) => {
    if (techSet.size && !techSet.has(t)) {
      issues.push({
        rule_code: 'SYNTAX-TAXONOMY',
        severity: 'error',
        field: 'techniques',
        target_id: col.collection_id,
        message: `Technique '${t}' is not in detections/taxonomies.yaml.`,
      });
    }
  });

  (col.rules || []).forEach((r) => {
    if (rtSet.size && !rtSet.has(r.rule_type)) {
      issues.push({
        rule_code: 'SYNTAX-TAXONOMY',
        severity: 'error',
        field: 'rule_type',
        target_id: r.rule_id,
        message: `Rule type '${r.rule_type}' is not in detections/taxonomies.yaml.`,
      });
    }
    if (dsSet.size && !dsSet.has(r.data_source)) {
      issues.push({
        rule_code: 'SYNTAX-TAXONOMY',
        severity: 'error',
        field: 'data_source',
        target_id: r.rule_id,
        message: `Data source '${r.data_source || '(empty)'}' is not in detections/taxonomies.yaml.`,
      });
    }
    if (rmSet.size && !rmSet.has(r.result_mode)) {
      issues.push({
        rule_code: 'SYNTAX-TAXONOMY',
        severity: 'error',
        field: 'result_mode',
        target_id: r.rule_id,
        message: `Result mode '${r.result_mode}' is not in detections/taxonomies.yaml.`,
      });
    }
    if (r.priority_override && prioSet.size && !prioSet.has(r.priority_override)) {
      issues.push({
        rule_code: 'SYNTAX-TAXONOMY',
        severity: 'error',
        field: 'priority_override',
        target_id: r.rule_id,
        message: `Priority override '${r.priority_override}' is not in detections/taxonomies.yaml.`,
      });
    }

    // Plugin rule mirror: META-ANALYST-INSTRUCTIONS
    if (r.result_mode === 'alert' && !String(col.analyst_instructions || '').trim()) {
      issues.push({
        rule_code: 'META-ANALYST-INSTRUCTIONS',
        severity: 'warning',
        field: 'analyst_instructions',
        target_id: r.rule_id,
        message: `Rule '${r.rule_id}' uses result_mode='alert' but collection 'analyst_instructions' is empty.`,
      });
    }

    // Query syntax validation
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
      if (r.rule_type === 'XSIAM' && !/^(dataset|preset|config|datamodel)\b/i.test(q)) {
        issues.push({
          rule_code: 'SYNTAX-BACKEND-QUERY',
          severity: 'warning',
          field: 'query',
          target_id: r.rule_id,
          message: "XSIAM XQL queries typically start with 'dataset =', 'preset =', or 'datamodel'.",
        });
      }
    }
  });

  const error_count = issues.filter((i) => i.severity === 'error').length;
  const warning_count = issues.filter((i) => i.severity === 'warning').length;
  return { valid: error_count === 0, error_count, warning_count, issues };
}

/* ---------------- YAML SERIALIZER & ZERO-TOKEN GITHUB URL BUILDER ---------------- */
function yamlScalar(v) {
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'boolean' || typeof v === 'number') return String(v);
  return JSON.stringify(String(v));
}

function serializeYamlDict(obj, indent = '  ') {
  const keys = Object.keys(obj || {});
  if (!keys.length) return [];
  const lines = [];
  keys.forEach((k) => {
    const val = obj[k];
    if (Array.isArray(val)) {
      lines.push(`${indent}${k}:`);
      val.forEach((el) => lines.push(`${indent}  - ${yamlScalar(el)}`));
    } else if (val && typeof val === 'object') {
      lines.push(`${indent}${k}:`);
      serializeYamlDict(val, indent + '  ').forEach((l) => lines.push(l));
    } else {
      lines.push(`${indent}${k}: ${yamlScalar(val)}`);
    }
  });
  return lines;
}

function serializeCollectionYaml(col) {
  const lines = [
    `collection_id: ${yamlScalar(col.collection_id)}`,
    `title: ${yamlScalar(col.title)}`,
    `description: ${yamlScalar(col.description || '')}`,
    `analyst_instructions: ${yamlScalar(col.analyst_instructions || '')}`,
    `cron_pattern: ${yamlScalar(col.cron_pattern)}`,
    `start_time: ${yamlScalar(col.start_time)}`,
    `end_time: ${yamlScalar(col.end_time)}`,
    `category: ${yamlScalar(col.category)}`,
    `techniques:`,
  ];
  (col.techniques || []).forEach((t) => lines.push(`  - ${yamlScalar(t)}`));
  lines.push(`priority: ${yamlScalar(col.priority)}`);
  const colExtLines = serializeYamlDict(col.extensions, '  ');
  if (colExtLines.length) {
    lines.push(`extensions:`);
    colExtLines.forEach((l) => lines.push(l));
  }
  lines.push(`rules:`);
  (col.rules || []).forEach((r) => {
    lines.push(`  - rule_id: ${yamlScalar(r.rule_id)}`);
    lines.push(`    suffix: ${yamlScalar(r.suffix || '')}`);
    lines.push(`    rule_type: ${yamlScalar(r.rule_type)}`);
    lines.push(`    data_source: ${yamlScalar(r.data_source)}`);
    lines.push(`    result_mode: ${yamlScalar(r.result_mode)}`);
    lines.push(`    priority_override: ${r.priority_override ? yamlScalar(r.priority_override) : 'null'}`);
    lines.push(`    released: ${Boolean(r.released)}`);
    lines.push(`    has_run_active: ${Boolean(r.has_run_active)}`);
    lines.push(`    query: |`);
    String(r.query || '')
      .split('\n')
      .forEach((ql) => lines.push(`      ${ql}`));
    const rExtLines = serializeYamlDict(r.extensions, '      ');
    if (rExtLines.length) {
      lines.push(`    extensions:`);
      rExtLines.forEach((l) => lines.push(l));
    }
  });
  return lines.join('\n') + '\n';
}

function serializeTaxonomySectionYaml(section, items) {
  const lines = [`section: ${yamlScalar(section)}`, `items:`];
  (items || []).forEach((item) => {
    const keys = Object.keys(item);
    if (!keys.length) return;
    keys.forEach((k, idx) => {
      const prefix = idx === 0 ? '  - ' : '    ';
      const val = item[k];
      if (Array.isArray(val)) {
        lines.push(`${prefix}${k}: [${val.map((x) => yamlScalar(x)).join(', ')}]`);
      } else {
        lines.push(`${prefix}${k}: ${yamlScalar(val ?? '')}`);
      }
    });
  });
  return lines.join('\n') + '\n';
}

function serializeGovernanceYaml(gov) {
  const lines = [
    `solo_testing_mode:`,
    `  enabled: ${Boolean(gov.solo_testing_mode?.enabled)}`,
    `  active_role_for_keepwatch: ${yamlScalar(gov.solo_testing_mode?.active_role_for_keepwatch || 'manager')}`,
    `  allow_proposer_self_approval: ${Boolean(gov.solo_testing_mode?.allow_proposer_self_approval)}`,
    `managers:`,
  ];
  (gov.managers || []).forEach((u) => lines.push(`  - ${yamlScalar(u)}`));
  lines.push(`peers:`);
  (gov.peers || []).forEach((u) => lines.push(`  - ${yamlScalar(u)}`));
  lines.push(`auto_merge_direct_edits: ${Boolean(gov.auto_merge_direct_edits)}`);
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

  if (orig && orig.collection_id !== col.collection_id) {
    role = 'manager';
    reasons.push(`Collection ID cannot be changed from '${orig.collection_id}' to '${col.collection_id}'.`);
  }

  for (const r of col.rules || []) {
    const prev = origMap[r.rule_id];
    if (!prev || !prev.released) {
      role = 'manager';
      gatedIds.push(r.rule_id);
      reasons.push(`New rule '${r.rule_id}' requires Manager Approval before release.`);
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

  // Removing an existing platform rule requires Manager Approval
  if (orig && orig.collection_id === col.collection_id) {
    const currentIds = new Set((col.rules || []).map((r) => r.rule_id));
    (orig.rules || []).forEach((oldRule) => {
      if (!currentIds.has(oldRule.rule_id)) {
        role = 'manager';
        gatedIds.push(oldRule.rule_id);
        reasons.push(`Removing platform rule '${oldRule.rule_id}' requires Manager Approval.`);
      }
    });
  }

  return { role, reasons, gatedIds };
}

function buildGithubUrlsClient(orig, col) {
  const gate = computeApprovalGate(orig, col);
  const staged = deepClone(col);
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
      ? 'Manager Approval Required (New or Removed Platform Rule)'
      : gate.role === 'peer'
      ? 'Peer Approval Required (Result-Mode Transition)'
      : 'Direct Auto-Merge (Existing Rule Edit — No Peer Review Needed)';

  const targetFile = `detections/collections/${col.collection_id}-${slugify(col.title)}.yaml`;
  const title = `[LODE] ${col.collection_id}: ${col.title}`;
  const bullets = gate.reasons.length
    ? gate.reasons.map((x) => `- ${x}`).join('\n')
    : '- Existing rule edit (auto-merge eligible once CI lint passes).';

  const issueBody =
    `<!-- lode-proposal-v1 kind=collection -->\n` +
    `### LODE Validated Change Proposal\n` +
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
  const urlTooLong = issueUrl.length > MAX_URL_QUERY_CHARS || webForkUrl.length > MAX_URL_QUERY_CHARS;

  return { gate, yamlText, issueUrl, webForkUrl, tier, label, urlTooLong };
}

function buildTaxonomyProposalUrlClient(section) {
  const items = state.taxonomies[section] || [];
  const yamlBody = serializeTaxonomySectionYaml(section, items);
  const title = `[LODE] Update Taxonomy Field List: ${section}`;
  const body =
    `<!-- lode-proposal-v1 kind=taxonomy_section section=${section} -->\n` +
    `### LODE Taxonomy Field List Update\n` +
    `- **Target File**: \`detections/taxonomies.yaml\`\n` +
    `- **Section**: \`${section}\`\n` +
    `- **Conditional Approval Tier**: **Manager Approval Required** (\`approval:manager\`)\n\n` +
    `\`\`\`yaml\n${yamlBody}\`\`\`\n`;
  const params = new URLSearchParams({
    labels: 'lode-proposal,lode-taxonomy,approval:manager',
    title,
    body,
  });
  return `https://github.com/${state.githubRepo}/issues/new?${params.toString()}`;
}

function buildGovernanceProposalUrlClient() {
  const yamlBody = serializeGovernanceYaml(state.governance);
  const title = '[LODE] Update Governance & Reviewer Tiers';
  const body =
    `<!-- lode-proposal-v1 kind=governance -->\n` +
    `### LODE Governance Configuration Update\n` +
    `- **Target File**: \`detections/governance.yaml\`\n` +
    `- **Conditional Approval Tier**: **Manager Approval Required** (\`approval:manager\`)\n\n` +
    `\`\`\`yaml\n${yamlBody}\`\`\`\n`;
  const params = new URLSearchParams({
    labels: 'lode-proposal,approval:manager',
    title,
    body,
  });
  return `https://github.com/${state.githubRepo}/issues/new?${params.toString()}`;
}

function buildNewPythonLinterUrl() {
  const template = [
    '"""Custom multi-property lint rule plugin for LODE."""',
    '',
    'from __future__ import annotations',
    '',
    'from lode.linting.registry import LintContext, register_lint_rule',
    'from lode.models import LintIssue, RuleCollection',
    '',
    '',
    '@register_lint_rule(',
    '    code="CUSTOM-RULE-CHECK",',
    '    name="Custom Metadata / Query Check",',
    '    description="Describe what this lint rule checks across collection or rule properties.",',
    '    details="Explain why this check matters and how authors should remediate violations.",',
    '    default_severity="warning",',
    '    scope="collection",',
    '    checked_fields=["title", "priority", "result_mode"],',
    ')',
    'def check_custom_policy(collection: RuleCollection, ctx: LintContext) -> list[LintIssue]:',
    '    issues: list[LintIssue] = []',
    '    # Add checks across any collection or rule property here',
    '    return issues',
    '',
  ].join('\n');
  const params = new URLSearchParams({
    filename: 'lode/linting/plugins/custom_linter.py',
    value: template,
    message: 'Add custom LODE lint rule plugin',
  });
  return `https://github.com/${state.githubRepo}/new/main?${params.toString()}`;
}

/* ---------------- DATA BOOTSTRAP & LIVE GITHUB PR LOADER ---------------- */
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

async function fetchLiveGithubOpenPrs() {
  state.prsFetchError = null;
  try {
    const res = await fetch(
      `https://api.github.com/repos/${state.githubRepo}/pulls?state=open&per_page=30`,
      {
        cache: 'no-store',
        headers: { Accept: 'application/vnd.github+json' },
      }
    );
    if (!res.ok) {
      state.prsFetchError = `GitHub API returned HTTP ${res.status}. Open GitHub directly to inspect PRs.`;
      state.liveGithubPrs = [];
    } else {
      const prs = await res.json();
      state.liveGithubPrs = Array.isArray(prs)
        ? prs.map((pr) => ({
            number: pr.number,
            title: pr.title,
            user: pr.user?.login || 'github-user',
            branch: pr.head?.ref || '',
            labels: (pr.labels || []).map((l) => l.name),
            created_at: pr.created_at,
            html_url: pr.html_url,
            files_url: `${pr.html_url}/files`,
          }))
        : [];
    }
  } catch (err) {
    state.prsFetchError = `Could not reach GitHub API (${err?.message || 'network error'}).`;
    state.liveGithubPrs = [];
  }
  state.prsLastFetched = new Date();
  updateBadges();
  if (!document.getElementById('review-queue-modal').classList.contains('hidden')) {
    renderReviewQueueModal();
  }
}

async function bootstrap() {
  if (!state.staticMode) {
    try {
      const [taxRes, colRes, lintRulesRes] = await Promise.all([
        apiFetch('/api/taxonomies'),
        apiFetch('/api/collections'),
        apiFetch('/api/lint/rules'),
      ]);
      state.githubRepo = taxRes.github_repo || 'keepwatch/LODE';
      state.taxonomies = deepClone(taxRes.taxonomies || {});
      state.originalTaxonomies = deepClone(taxRes.taxonomies || {});
      if (taxRes.governance) {
        state.governance = deepClone(taxRes.governance);
      }
      state.originalGovernance = deepClone(state.governance);
      state.columns = taxRes.columns || [];
      state.collections = colRes.collections || [];
      state.builtinLintMeta = lintRulesRes.rules || [];
    } catch (_) {
      const bundleRes = await fetch('./data/bundle.json');
      window.__LODE_STATIC_BUNDLE__ = await bundleRes.json();
      state.staticMode = true;
    }
  }

  if (state.staticMode && window.__LODE_STATIC_BUNDLE__) {
    const b = window.__LODE_STATIC_BUNDLE__;
    state.githubRepo = b.github_repo || 'keepwatch/LODE';
    state.taxonomies = deepClone(b.taxonomies || {});
    state.originalTaxonomies = deepClone(b.taxonomies || {});
    if (b.governance) {
      state.governance = deepClone(b.governance);
    }
    state.originalGovernance = deepClone(state.governance);
    state.columns = b.columns || [];
    state.collections = deepClone(b.collections || []);
    state.builtinLintMeta = b.lint_rules || [];
  }

  // Show local API save buttons only when connected to FastAPI backend
  document.getElementById('btn-save-local').classList.toggle('hidden', state.staticMode);
  document.getElementById('btn-tax-save-local').classList.toggle('hidden', state.staticMode);

  // Repo links
  document.getElementById('gh-all-pulls-link').href = `https://github.com/${state.githubRepo}/pulls`;
  document.getElementById('review-queue-repo-label').textContent = state.githubRepo;
  document.getElementById('link-browse-lint-engine').href = `https://github.com/${state.githubRepo}/tree/main/lode/linting`;
  document.getElementById('link-new-lint-plugin').href = buildNewPythonLinterUrl();

  state.exportSelectedCols = new Set(state.columns.map((c) => c.key));

  populateFilterFieldDropdown();
  populateEditorCollectionSwitcher();
  populatePipelineRuleDropdown();
  populatePipelineSigmaTargets();
  renderLinterTab();
  renderTaxonomiesPanel();
  refreshJoinedRulesView();
  updateBadges();
  updateDirtyBanner();
  fetchLiveGithubOpenPrs();

  if (state.collections.length > 0 && !state.editingCollection) {
    loadCollectionIntoEditor(state.collections[0].collection_id, true);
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

function updateBadges() {
  const allRules = getAllJoinedRules();
  document.getElementById('badge-rules-count').textContent = allRules.length;
  document.getElementById('badge-pending-reviews').textContent = state.liveGithubPrs.length;
}

/* ---------------- TAB NAVIGATION ---------------- */
document.querySelectorAll('.nav-tab').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll('.nav-tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === tabName));
  ['library', 'editor', 'linter', 'taxonomies', 'pipeline'].forEach((name) => {
    document.getElementById(`view-${name}`).classList.toggle('hidden', name !== tabName);
  });
  if (tabName === 'linter') renderLinterTab();
  if (tabName === 'taxonomies') renderTaxonomiesPanel();
  if (tabName === 'pipeline') runPipelineSimulation();
  updateDirtyBanner();
}

/* ---------------- LIVE GITHUB REVIEW QUEUE MODAL ---------------- */
document.getElementById('btn-open-review-queue').addEventListener('click', () => {
  renderReviewQueueModal();
  document.getElementById('review-queue-modal').classList.remove('hidden');
  fetchLiveGithubOpenPrs();
});
document.getElementById('btn-refresh-reviews').addEventListener('click', fetchLiveGithubOpenPrs);
document.getElementById('review-queue-close-btn').addEventListener('click', () => {
  document.getElementById('review-queue-modal').classList.add('hidden');
});

function renderReviewQueueModal() {
  const metaEl = document.getElementById('review-queue-meta');
  const container = document.getElementById('review-queue-list');
  const fetchedLabel = state.prsLastFetched
    ? `Last synced ${state.prsLastFetched.toLocaleTimeString()}`
    : 'Syncing with GitHub...';

  if (state.prsFetchError) {
    metaEl.textContent = `${state.prsFetchError} (${fetchedLabel})`;
  } else {
    metaEl.textContent = `${state.liveGithubPrs.length} open Pull Request(s) on ${state.githubRepo} — ${fetchedLabel}`;
  }

  if (state.liveGithubPrs.length === 0) {
    container.innerHTML = `<div class="empty-state">${
      state.prsFetchError
        ? escapeHtml(state.prsFetchError)
        : 'No open Pull Requests awaiting review on GitHub right now.'
    }</div>`;
    return;
  }

  container.innerHTML = state.liveGithubPrs
    .map((pr) => {
      const labelHtml = pr.labels
        .map((l) => {
          const cls = l.includes('manager')
            ? 'manager'
            : l.includes('peer')
            ? 'peer'
            : l.includes('auto-merge')
            ? 'auto'
            : '';
          return `<span class="label-pill ${cls}">${escapeHtml(l)}</span>`;
        })
        .join(' ');
      const createdDate = pr.created_at ? new Date(pr.created_at).toLocaleString() : '';
      return `
        <div class="pr-card">
          <div style="min-width:0; flex:1 1 340px;">
            <div style="display:flex; align-items:center; gap:0.45rem; flex-wrap:wrap;">
              <strong class="mono">PR #${escapeHtml(pr.number)}</strong>
              ${labelHtml}
              <span style="font-size:12px; color:var(--text-muted);">by @${escapeHtml(pr.user)}</span>
            </div>
            <div style="font-weight:600; margin-top:0.25rem;">${escapeHtml(pr.title)}</div>
            <div style="font-size:11.5px; color:var(--text-muted); margin-top:0.15rem;">
              Branch: <code class="mono">${escapeHtml(pr.branch)}</code>${createdDate ? ` &middot; Opened ${escapeHtml(createdDate)}` : ''}
            </div>
          </div>
          <div style="display:flex; gap:0.4rem; flex-wrap:wrap;">
            <a class="btn btn-sm" href="${escapeHtml(pr.files_url)}" target="_blank" rel="noopener" style="text-decoration:none;">
              View Diff &#8599;
            </a>
            <a class="btn btn-sm btn-primary" href="${escapeHtml(pr.html_url)}" target="_blank" rel="noopener" style="text-decoration:none;">
              Review &amp; Approve PR #${escapeHtml(pr.number)} &#8599;
            </a>
          </div>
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
            <div class="mono" style="font-size:11px; color:var(--text-muted);" title="Collection ID">${escapeHtml(r.collection_id)}</div>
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
              <button class="btn btn-sm" type="button" data-dryrun-rule="${escapeHtml(r.rule_id)}">Preview</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join('');

  tbody.querySelectorAll('[data-edit-col]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetId = btn.dataset.editCol;
      if (state.editingCollection?.collection_id === targetId && !state.isNewCollection) {
        switchTab('editor');
        return;
      }
      if (!confirmDiscardIfEditorDirty()) return;
      loadCollectionIntoEditor(targetId, true);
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
  if (!confirmDiscardIfEditorDirty()) return;
  initBlankCollectionInEditor(true);
  switchTab('editor');
});

/* ---------------- TYPE-TO-FILTER PICKER MODAL ---------------- */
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

  document.getElementById('picker-match-meta').textContent = `Showing ${matched.length} of ${allOptions.length} options`;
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

/* ---------------- VIEW 2: COLLECTION & RULE EDITOR ---------------- */
function populateEditorCollectionSwitcher(includeNewOption = false) {
  const sel = document.getElementById('editor-collection-switcher');
  const opts = [];
  if (includeNewOption) {
    opts.push(`<option value="${NEW_COLLECTION_OPTION}">— New Collection (Unsaved) —</option>`);
  }
  state.collections.forEach((c) => {
    opts.push(
      `<option value="${escapeHtml(c.collection_id)}">${escapeHtml(c.title)} (${escapeHtml(c.collection_id.slice(0, 8))}…)</option>`
    );
  });
  sel.innerHTML = opts.join('');
}

document.getElementById('editor-collection-switcher').addEventListener('change', (e) => {
  const val = e.target.value;
  if (val === NEW_COLLECTION_OPTION) return;
  if (!confirmDiscardIfEditorDirty()) {
    e.target.value = state.isNewCollection
      ? NEW_COLLECTION_OPTION
      : state.editingCollection?.collection_id || '';
    return;
  }
  loadCollectionIntoEditor(val, true);
});

document.getElementById('btn-editor-fresh').addEventListener('click', () => {
  if (!confirmDiscardIfEditorDirty()) return;
  initBlankCollectionInEditor(true);
});

document.getElementById('btn-copy-collection-id').addEventListener('click', () => {
  if (state.editingCollection?.collection_id) {
    copyText(state.editingCollection.collection_id, 'Copied Collection ID.');
  }
});

function loadCollectionIntoEditor(collectionId, skipConfirm = false) {
  if (!skipConfirm && !confirmDiscardIfEditorDirty()) return;
  const found = state.collections.find((c) => c.collection_id === collectionId);
  if (!found) return;
  state.isNewCollection = false;
  state.originalEditingCollection = deepClone(found);
  state.editingCollection = deepClone(found);
  populateEditorCollectionSwitcher(false);
  document.getElementById('editor-collection-switcher').value = collectionId;
  document.getElementById('editor-heading').textContent = `Edit Collection: ${found.title}`;
  syncEditorDomFromState();
}

function initBlankCollectionInEditor(skipConfirm = false) {
  if (!skipConfirm && !confirmDiscardIfEditorDirty()) return;
  state.isNewCollection = true;
  state.originalEditingCollection = null;
  state.editingCollection = {
    collection_id: generateGuid(),
    title: '',
    description: '',
    analyst_instructions: '',
    cron_pattern: '0 * * * *',
    start_time: '-75m',
    end_time: '-15m',
    category: '',
    techniques: [],
    priority: 'Medium',
    extensions: {},
    rules: [],
  };
  populateEditorCollectionSwitcher(true);
  document.getElementById('editor-collection-switcher').value = NEW_COLLECTION_OPTION;
  document.getElementById('editor-heading').textContent = 'New Collection';
  syncEditorDomFromState();
}

function syncEditorDomFromState() {
  const col = state.editingCollection;
  if (!col) return;
  document.getElementById('ed-collection-id').value = col.collection_id;
  document.getElementById('ed-title').value = col.title || '';
  document.getElementById('ed-cron').value = col.cron_pattern || '';
  document.getElementById('ed-start-time').value = col.start_time || '';
  document.getElementById('ed-end-time').value = col.end_time || '';
  document.getElementById('ed-description').value = col.description || '';
  document.getElementById('ed-instructions').value = col.analyst_instructions || '';

  document.getElementById('picker-category').innerHTML = `<span>${escapeHtml(col.category || 'Select Category...')}</span><span>&#9662;</span>`;
  document.getElementById('picker-priority').innerHTML = `<span>${escapeHtml(col.priority || 'Select Priority...')}</span><span>&#9662;</span>`;
  const techText = col.techniques?.length ? col.techniques.join('; ') : 'Select ATT&CK Techniques...';
  document.getElementById('picker-techniques').innerHTML = `<span style="overflow:hidden; text-overflow:ellipsis;">${escapeHtml(techText)}</span><span>&#9662;</span>`;

  renderEditorRuleCards();
  refreshLiveLintAndUrls();
  updateDirtyBanner();
}

function renderEditorRuleCards() {
  const container = document.getElementById('editor-rules-container');
  const rules = state.editingCollection?.rules || [];
  const ruleTypes = state.taxonomies.rule_types || [];
  const nonSigmaTargets = ruleTypes.filter((rt) => rt.value !== 'Sigma');

  if (rules.length === 0) {
    container.innerHTML = `<div class="empty-state">No platform rules in this collection yet. Click <strong>Add Rule</strong> to add one.</div>`;
    return;
  }

  container.innerHTML = rules
    .map((rule, idx) => {
      const ruleTypeOptions = ruleTypes
        .map(
          (rt) =>
            `<option value="${escapeHtml(rt.value)}" ${rule.rule_type === rt.value ? 'selected' : ''}>${escapeHtml(rt.value)}${rt.language ? ` (${escapeHtml(rt.language)})` : ''}</option>`
        )
        .join('');
      const currentTarget = rule.extensions?.target_backend || (nonSigmaTargets[0]?.value || 'Splunk');
      const sigmaTargetBlock =
        rule.rule_type === 'Sigma'
          ? `
          <div class="field-group">
            <label class="field-label">Target SIEM Backend (Sigma)</label>
            <select class="select" data-rule-sigma-target="${idx}">
              ${nonSigmaTargets
                .map(
                  (t) =>
                    `<option value="${escapeHtml(t.value)}" ${currentTarget === t.value ? 'selected' : ''}>${escapeHtml(t.value)}</option>`
                )
                .join('')}
            </select>
          </div>`
          : '';

      return `
      <div class="rule-card">
        <div class="rule-card-header">
          <div style="display:flex; align-items:center; gap:0.5rem; flex-wrap:wrap;">
            <strong class="mono" style="font-size:12px;">${escapeHtml(rule.rule_id)}</strong>
            <span class="badge ${rule.released ? 'mode-correlate' : 'mode-test'}">${rule.released ? 'Released' : 'New Rule (Manager Gate)'}</span>
          </div>
          <div style="display:flex; gap:0.35rem;">
            <button class="btn btn-sm" type="button" data-copy-rule-id="${idx}">Copy ID</button>
            <button class="btn btn-sm btn-danger" type="button" data-rm-rule="${idx}">Remove Rule</button>
          </div>
        </div>

        <div class="form-grid-2" style="margin-bottom:0.65rem;">
          <div class="field-group">
            <label class="field-label">Rule ID</label>
            <input class="input mono" type="text" value="${escapeHtml(rule.rule_id)}" readonly />
          </div>
          <div class="field-group">
            <label class="field-label">Alert Name Suffix (appended to Collection Title)</label>
            <input class="input" type="text" data-rule-idx="${idx}" data-rule-field="suffix" value="${escapeHtml(rule.suffix)}" placeholder="e.g., ProcessAccess [Splunk]" />
          </div>
        </div>

        <div class="form-grid-2" style="margin-bottom:0.65rem;">
          <div class="field-group">
            <label class="field-label">Rule Type (Backend)</label>
            <select class="select" data-rule-type-select="${idx}">${ruleTypeOptions}</select>
          </div>
          ${sigmaTargetBlock}
          <div class="field-group">
            <span class="field-label">Data Source</span>
            <button class="picker-trigger" type="button" data-rule-picker="data_source" data-rule-idx="${idx}">
              <span>${escapeHtml(rule.data_source || 'Select Data Source...')}</span><span>&#9662;</span>
            </button>
          </div>
        </div>

        <div class="form-grid-2" style="margin-bottom:0.65rem;">
          <div class="field-group">
            <span class="field-label">Result Mode</span>
            <button class="picker-trigger" type="button" data-rule-picker="result_mode" data-rule-idx="${idx}">
              <span class="badge mode-${escapeHtml(rule.result_mode)}">${escapeHtml(rule.result_mode)}</span><span>&#9662;</span>
            </button>
          </div>
          <div class="field-group">
            <span class="field-label">Priority Override</span>
            <button class="picker-trigger" type="button" data-rule-picker="priority_override" data-rule-idx="${idx}">
              <span>${escapeHtml(rule.priority_override || `Inherit (${state.editingCollection.priority})`)}</span><span>&#9662;</span>
            </button>
          </div>
        </div>

        <div class="field-group">
          <label class="field-label">Detection Query / Sigma YAML</label>
          <textarea class="textarea mono" rows="5" data-rule-idx="${idx}" data-rule-field="query" placeholder="Enter backend query or Sigma YAML...">${escapeHtml(rule.query)}</textarea>
        </div>
      </div>`;
    })
    .join('');

  container.querySelectorAll('[data-copy-rule-id]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const r = state.editingCollection.rules[Number(btn.dataset.copyRuleId)];
      if (r) copyText(r.rule_id, 'Copied Rule ID.');
    });
  });

  container.querySelectorAll('[data-rule-field]').forEach((inp) => {
    inp.addEventListener('input', () => {
      const idx = Number(inp.dataset.ruleIdx);
      const field = inp.dataset.ruleField;
      state.editingCollection.rules[idx][field] = inp.value;
      refreshLiveLintAndUrls();
      updateDirtyBanner();
    });
  });

  container.querySelectorAll('[data-rule-type-select]').forEach((sel) => {
    sel.addEventListener('change', () => {
      const idx = Number(sel.dataset.ruleTypeSelect);
      const rule = state.editingCollection.rules[idx];
      rule.rule_type = sel.value;
      if (rule.rule_type === 'Sigma') {
        rule.extensions = rule.extensions || {};
        if (!rule.extensions.target_backend) {
          rule.extensions.target_backend = (state.taxonomies.rule_types || []).find((rt) => rt.value !== 'Sigma')?.value || 'Splunk';
        }
      }
      renderEditorRuleCards();
      refreshLiveLintAndUrls();
      updateDirtyBanner();
    });
  });

  container.querySelectorAll('[data-rule-sigma-target]').forEach((sel) => {
    sel.addEventListener('change', () => {
      const idx = Number(sel.dataset.ruleSigmaTarget);
      const rule = state.editingCollection.rules[idx];
      rule.extensions = rule.extensions || {};
      rule.extensions.target_backend = sel.value;
      refreshLiveLintAndUrls();
      updateDirtyBanner();
    });
  });

  container.querySelectorAll('[data-rm-rule]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.dataset.rmRule);
      state.editingCollection.rules.splice(idx, 1);
      renderEditorRuleCards();
      refreshLiveLintAndUrls();
      updateDirtyBanner();
    });
  });

  container.querySelectorAll('[data-rule-picker]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const idx = Number(btn.dataset.ruleIdx);
      const field = btn.dataset.rulePicker;
      const rule = state.editingCollection.rules[idx];
      const mapKey = {
        data_source: ['Select Data Source', state.taxonomies.data_sources, null],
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
          updateDirtyBanner();
        },
      });
    });
  });
}

['ed-title', 'ed-cron', 'ed-start-time', 'ed-end-time', 'ed-description', 'ed-instructions'].forEach((id) => {
  document.getElementById(id).addEventListener('input', () => {
    if (!state.editingCollection) return;
    state.editingCollection.title = document.getElementById('ed-title').value;
    state.editingCollection.cron_pattern = document.getElementById('ed-cron').value;
    state.editingCollection.start_time = document.getElementById('ed-start-time').value;
    state.editingCollection.end_time = document.getElementById('ed-end-time').value;
    state.editingCollection.description = document.getElementById('ed-description').value;
    state.editingCollection.analyst_instructions = document.getElementById('ed-instructions').value;
    refreshLiveLintAndUrls();
    updateDirtyBanner();
  });
});

document.getElementById('picker-category').addEventListener('click', () => {
  openApprovedPicker({
    title: 'Select Category (ATT&CK Tactic)',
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
    title: 'Select ATT&CK Techniques (Multi-Select)',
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
  const firstType = (state.taxonomies.rule_types || [])[0]?.value || 'Splunk';
  const firstDs = (state.taxonomies.data_sources || [])[0]?.value || '';
  col.rules.push({
    rule_id: generateGuid(),
    suffix: '',
    rule_type: firstType,
    data_source: firstDs,
    result_mode: 'test',
    priority_override: null,
    released: false,
    has_run_active: false,
    query: '',
    extensions: {},
  });
  renderEditorRuleCards();
  refreshLiveLintAndUrls();
  updateDirtyBanner();
});

function refreshLiveLintAndUrls() {
  if (!state.editingCollection) return;
  const report = runClientLint(state.editingCollection);
  renderLiveLintReport(report);

  const built = buildGithubUrlsClient(state.originalEditingCollection, state.editingCollection);
  const gateEl = document.getElementById('live-approval-preview');
  if (!built.gate.role) {
    gateEl.className = 'lint-card lint-ok';
    gateEl.innerHTML = `<strong>Conditional Policy: Direct Auto-Merge</strong><div style="font-size:12px; margin-top:2px;">Existing rule edit — CI auto-merges without peer review once lint passes.</div>`;
  } else {
    gateEl.className = 'lint-card lint-warn';
    const badge = built.gate.role === 'manager'
      ? 'Conditional Policy: Manager Approval Required'
      : 'Conditional Policy: Peer Approval Required';
    gateEl.innerHTML = `<strong>${badge}</strong><ul style="margin:4px 0 0 16px; padding:0; font-size:12px;">${built.gate.reasons
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join('')}</ul>`;
  }

  document.getElementById('url-length-warning').classList.toggle('hidden', !built.urlTooLong);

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
    summaryEl.innerHTML = `<strong>Pre-CI Blocked: ${report.error_count} Error(s)</strong> (${report.warning_count} warning(s))`;
  } else if (report.warning_count > 0) {
    summaryEl.className = 'lint-card lint-warn';
    summaryEl.innerHTML = `<strong>Pre-CI Valid with ${report.warning_count} Warning(s)</strong>`;
  } else {
    summaryEl.className = 'lint-card lint-ok';
    summaryEl.innerHTML = `<strong>All Pre-CI Checks Passed</strong>`;
  }

  listEl.innerHTML = (report.issues || [])
    .map(
      (iss) => `
      <div class="lint-card ${iss.severity === 'error' ? 'lint-err' : 'lint-warn'}" style="margin:0; padding:0.55rem 0.75rem;">
        <div class="mono" style="font-size:11px; font-weight:700;">[${escapeHtml(iss.severity.toUpperCase())}] ${escapeHtml(iss.rule_code)} &middot; ${escapeHtml(iss.field)}</div>
        <div style="font-size:12px; margin-top:2px;">${escapeHtml(iss.message)}</div>
      </div>`
    )
    .join('');
}

document.getElementById('btn-copy-yaml').addEventListener('click', () => {
  const built = buildGithubUrlsClient(state.originalEditingCollection, state.editingCollection);
  copyText(built.yamlText, 'Copied validated Collection YAML to clipboard.');
});

document.getElementById('btn-save-local').addEventListener('click', async () => {
  if (state.staticMode) return;
  const report = runClientLint(state.editingCollection);
  if (!report.valid) {
    showToast(`Fix ${report.error_count} error(s) before saving.`);
    return;
  }
  try {
    const res = await apiFetch('/api/collections', {
      method: 'POST',
      body: JSON.stringify({ collection: state.editingCollection }),
    });
    await bootstrap();
    if (res.outcome === 'queued_for_github_review') {
      showToast(`Saved proposal ${res.proposal.proposal_id} locally (${res.required_role.toUpperCase()} review).`);
    } else {
      loadCollectionIntoEditor(res.collection.collection_id, true);
      showToast(`Saved collection ${res.collection.collection_id} to local API.`);
    }
  } catch (err) {
    showToast(`Save failed: ${err.message}`);
  }
});

/* ---------------- VIEW 3: DEDICATED LINTER TAB ---------------- */
function renderLinterTab() {
  const dir = document.getElementById('lint-rules-directory');
  const rules = state.builtinLintMeta || [];
  dir.innerHTML = `
    <div class="form-grid-2">
      ${rules
        .map((r) => {
          const fieldPills = (r.checked_fields || [])
            .map((f) => `<span class="field-pill">${escapeHtml(f)}</span>`)
            .join(' ');
          const ghLink = r.github_url
            ? `<a class="btn-link-accent" href="${escapeHtml(r.github_url)}" target="_blank" rel="noopener">View Implementation on GitHub (${escapeHtml(r.source_file)}#L${escapeHtml(r.start_line)}-L${escapeHtml(r.end_line)}) &#8599;</a>`
            : '';
          return `
            <div class="lint-rule-card">
              <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; flex-wrap:wrap;">
                <strong class="mono">${escapeHtml(r.code)}</strong>
                <div style="display:flex; gap:0.35rem; align-items:center;">
                  <span class="field-pill">scope: ${escapeHtml(r.scope || 'collection')}</span>
                  <span class="badge ${r.default_severity === 'error' ? 'mode-alert' : 'mode-test'}">${escapeHtml(r.default_severity)}</span>
                </div>
              </div>
              <div style="font-weight:600; font-size:13.5px;">${escapeHtml(r.name)}</div>
              <div style="font-size:12.5px; color:var(--text-secondary);">${escapeHtml(r.details || r.description)}</div>
              ${fieldPills ? `<div style="display:flex; flex-wrap:wrap; gap:0.3rem; align-items:center; margin-top:0.15rem;"><span style="font-size:11px; color:var(--text-muted);">Checks:</span> ${fieldPills}</div>` : ''}
              ${ghLink ? `<div style="margin-top:0.25rem;">${ghLink}</div>` : ''}
            </div>
          `;
        })
        .join('')}
    </div>
  `;

  // Library-wide lint status
  let totalErrors = 0;
  let totalWarnings = 0;
  const rowsHtml = state.collections
    .map((col) => {
      const rep = runClientLint(col);
      totalErrors += rep.error_count;
      totalWarnings += rep.warning_count;
      const statusBadge =
        rep.error_count > 0
          ? `<span class="badge mode-alert">Error</span>`
          : rep.warning_count > 0
          ? `<span class="badge mode-test">Warning</span>`
          : `<span class="badge mode-correlate">Pass</span>`;
      const diags = rep.issues.length
        ? rep.issues
            .map(
              (i) =>
                `<div style="font-size:11.5px; margin-bottom:2px;"><code class="mono">${escapeHtml(i.rule_code)}</code> (${escapeHtml(i.field)}): ${escapeHtml(i.message)}</div>`
            )
            .join('')
        : `<span style="color:var(--text-muted); font-size:12px;">No issues detected.</span>`;
      return `
        <tr>
          <td>
            <div style="font-weight:600;">${escapeHtml(col.title)}</div>
            <div class="mono" style="font-size:11px; color:var(--text-muted);">${escapeHtml(col.collection_id)}</div>
          </td>
          <td>${statusBadge}</td>
          <td class="mono">${rep.error_count}</td>
          <td class="mono">${rep.warning_count}</td>
          <td>${diags}</td>
          <td><button class="btn btn-sm" type="button" data-lint-edit="${escapeHtml(col.collection_id)}">Open in Editor</button></td>
        </tr>
      `;
    })
    .join('');

  document.getElementById('library-lint-totals').textContent =
    `${state.collections.length} collection(s) — ${totalErrors} error(s), ${totalWarnings} warning(s)`;
  const tbody = document.getElementById('library-lint-tbody');
  tbody.innerHTML = rowsHtml;
  tbody.querySelectorAll('[data-lint-edit]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (!confirmDiscardIfEditorDirty()) return;
      loadCollectionIntoEditor(btn.dataset.lintEdit, true);
      switchTab('editor');
    });
  });
}

/* ---------------- VIEW 4: FIELD LISTS & SETTINGS ---------------- */
const TAX_SECTION_SCHEMA = {
  categories: {
    label: 'Categories',
    fields: [
      { key: 'value', label: 'Value', placeholder: 'e.g., Reconnaissance (TA0043)' },
      { key: 'tactic_id', label: 'Tactic ID', placeholder: 'e.g., TA0043' },
      { key: 'description', label: 'Description', placeholder: 'Short tactic description' },
    ],
  },
  priorities: {
    label: 'Priorities',
    fields: [
      { key: 'value', label: 'Priority Name', placeholder: 'e.g., Urgent' },
      { key: 'description', label: 'SLA / Description', placeholder: 'e.g., Immediate SOC escalation' },
    ],
  },
  techniques: {
    label: 'ATT&CK Techniques',
    searchable: true,
    fields: [
      { key: 'value', label: 'Technique ID & Name', placeholder: 'e.g., T1595 - Active Scanning' },
      { key: 'tactic_ids', label: 'Tactic IDs (comma-sep)', isList: true, placeholder: 'e.g., TA0043' },
    ],
  },
  rule_types: {
    label: 'Rule Type Backends',
    fields: [
      { key: 'value', label: 'Backend Name', placeholder: 'e.g., Chronicle' },
      { key: 'language', label: 'Query Language', placeholder: 'e.g., YARA-L' },
      { key: 'description', label: 'Description', placeholder: 'Platform description' },
    ],
  },
  result_modes: {
    label: 'Result Modes & Definitions',
    fields: [
      { key: 'value', label: 'Result Mode', placeholder: 'e.g., hunt' },
      { key: 'description', label: 'Definition / Description', placeholder: 'What happens when a rule runs in this mode' },
    ],
  },
  data_sources: {
    label: 'Data Sources',
    fields: [
      { key: 'value', label: 'Data Source Name', placeholder: 'e.g., GCP Cloud Audit Logs' },
      { key: 'category', label: 'Category', placeholder: 'e.g., Cloud' },
    ],
  },
};

document.querySelectorAll('#tax-subtabs [data-tax-section]').forEach((btn) => {
  btn.addEventListener('click', () => {
    state.activeTaxSection = btn.dataset.taxSection;
    document.querySelectorAll('#tax-subtabs .subtab-btn').forEach((b) => b.classList.toggle('active', b === btn));
    renderTaxonomiesPanel();
  });
});

function updateTaxonomyActionLinks() {
  const sec = state.activeTaxSection;
  const proposeBtn = document.getElementById('btn-tax-propose-pr');
  const editGhBtn = document.getElementById('btn-tax-edit-github');
  if (sec === 'governance') {
    editGhBtn.href = `https://github.com/${state.githubRepo}/edit/main/detections/governance.yaml`;
    proposeBtn.href = buildGovernanceProposalUrlClient();
    proposeBtn.innerHTML = '1-Click GitHub Proposal &rarr; Update Governance PR &#8599;';
  } else {
    editGhBtn.href = `https://github.com/${state.githubRepo}/edit/main/detections/taxonomies.yaml`;
    proposeBtn.href = buildTaxonomyProposalUrlClient(sec);
    proposeBtn.innerHTML = `1-Click GitHub Proposal &rarr; Update ${escapeHtml(TAX_SECTION_SCHEMA[sec]?.label || sec)} PR &#8599;`;
  }
}

function renderTaxonomiesPanel() {
  const sec = state.activeTaxSection;
  const body = document.getElementById('tax-panel-body');
  updateTaxonomyActionLinks();

  if (sec === 'governance') {
    const gov = state.governance;
    const solo = gov.solo_testing_mode || {};
    body.innerHTML = `
      <div style="display:flex; flex-direction:column; gap:1rem;">
        <div class="info-banner">
          Controls which GitHub accounts satisfy <strong>Manager</strong> and <strong>Peer</strong> PR review gates in <code>detections/governance.yaml</code>.
          Solo-testing mode lets <code>@keepwatch</code> simulate any user level on real Pull Requests.
        </div>
        <div class="form-grid-2">
          <div style="border:1px solid var(--border-subtle); border-radius:var(--radius-md); padding:0.9rem; display:flex; flex-direction:column; gap:0.75rem;">
            <h3 style="margin:0; font-size:13.5px;">Solo-Testing Mode (Single GitHub Account)</h3>
            <label style="display:flex; align-items:center; gap:0.5rem; font-size:13px; cursor:pointer;">
              <input id="gov-solo-enabled" type="checkbox" ${solo.enabled ? 'checked' : ''} />
              Enable solo-testing mode for <code>@keepwatch</code>
            </label>
            <div class="field-group">
              <label class="field-label" for="gov-solo-role">Active Simulated Role for @keepwatch</label>
              <select id="gov-solo-role" class="select">
                <option value="manager" ${solo.active_role_for_keepwatch === 'manager' ? 'selected' : ''}>manager (satisfies Peer &amp; Manager gates)</option>
                <option value="peer" ${solo.active_role_for_keepwatch === 'peer' ? 'selected' : ''}>peer (satisfies Peer gates; blocked on Manager gates)</option>
                <option value="contributor" ${solo.active_role_for_keepwatch === 'contributor' ? 'selected' : ''}>contributor (blocked on all gated PR approvals)</option>
              </select>
            </div>
            <label style="display:flex; align-items:center; gap:0.5rem; font-size:13px; cursor:pointer;">
              <input id="gov-allow-self" type="checkbox" ${solo.allow_proposer_self_approval ? 'checked' : ''} />
              Allow proposer to self-approve PRs (solo testing)
            </label>
            <label style="display:flex; align-items:center; gap:0.5rem; font-size:13px; cursor:pointer;">
              <input id="gov-auto-merge" type="checkbox" ${gov.auto_merge_direct_edits ? 'checked' : ''} />
              Auto-merge direct edits (non-gated existing rule updates)
            </label>
          </div>
          <div style="border:1px solid var(--border-subtle); border-radius:var(--radius-md); padding:0.9rem; display:flex; flex-direction:column; gap:0.75rem;">
            <h3 style="margin:0; font-size:13.5px;">Reviewer Teams (GitHub Usernames)</h3>
            <div class="field-group">
              <label class="field-label" for="gov-managers">Managers (one GitHub login per line)</label>
              <textarea id="gov-managers" class="textarea mono" rows="4">${escapeHtml((gov.managers || []).join('\n'))}</textarea>
            </div>
            <div class="field-group">
              <label class="field-label" for="gov-peers">Peers (one GitHub login per line)</label>
              <textarea id="gov-peers" class="textarea mono" rows="4">${escapeHtml((gov.peers || []).join('\n'))}</textarea>
            </div>
          </div>
        </div>
      </div>
    `;

    const markGovDirty = () => {
      state.governance = {
        solo_testing_mode: {
          enabled: document.getElementById('gov-solo-enabled').checked,
          active_role_for_keepwatch: document.getElementById('gov-solo-role').value,
          allow_proposer_self_approval: document.getElementById('gov-allow-self').checked,
        },
        managers: document.getElementById('gov-managers').value.split('\n').map((s) => s.trim()).filter(Boolean),
        peers: document.getElementById('gov-peers').value.split('\n').map((s) => s.trim()).filter(Boolean),
        auto_merge_direct_edits: document.getElementById('gov-auto-merge').checked,
      };
      state.governanceDirty = JSON.stringify(state.governance) !== JSON.stringify(state.originalGovernance);
      updateTaxonomyActionLinks();
      updateDirtyBanner();
    };
    ['gov-solo-enabled', 'gov-solo-role', 'gov-allow-self', 'gov-auto-merge', 'gov-managers', 'gov-peers'].forEach((id) => {
      document.getElementById(id).addEventListener('input', markGovDirty);
      document.getElementById(id).addEventListener('change', markGovDirty);
    });
    return;
  }

  const schema = TAX_SECTION_SCHEMA[sec];
  const items = state.taxonomies[sec] || [];
  const filterNeedle = (schema.searchable ? state.techSearchFilter : '').trim().toLowerCase();

  const visibleEntries = items
    .map((item, idx) => ({ item, idx }))
    .filter(({ item }) => {
      if (!filterNeedle) return true;
      return JSON.stringify(item).toLowerCase().includes(filterNeedle);
    });

  const searchBar = schema.searchable
    ? `<input id="tax-tech-filter" class="input" type="search" style="max-width:340px;" placeholder="Filter ATT&CK techniques..." value="${escapeHtml(state.techSearchFilter)}" />`
    : '';

  const headerCells = schema.fields.map((f) => `<th>${escapeHtml(f.label)}</th>`).join('') + `<th style="width:90px;">Action</th>`;
  const rowCells = visibleEntries
    .map(({ item, idx }) => {
      const cells = schema.fields
        .map((f) => {
          const val = f.isList ? (item[f.key] || []).join(', ') : (item[f.key] ?? '');
          return `<td><input class="input" type="text" data-tax-idx="${idx}" data-tax-field="${escapeHtml(f.key)}" data-tax-list="${f.isList ? '1' : '0'}" value="${escapeHtml(val)}" /></td>`;
        })
        .join('');
      return `<tr>${cells}<td><button class="btn btn-sm btn-danger" type="button" data-tax-rm="${idx}">Remove</button></td></tr>`;
    })
    .join('');

  const addInputs = schema.fields
    .map(
      (f) =>
        `<div class="field-group" style="flex:1 1 180px;">
          <label class="field-label">${escapeHtml(f.label)}</label>
          <input class="input" type="text" data-tax-add-field="${escapeHtml(f.key)}" data-tax-add-list="${f.isList ? '1' : '0'}" placeholder="${escapeHtml(f.placeholder || '')}" />
        </div>`
    )
    .join('');

  body.innerHTML = `
    <div style="display:flex; flex-direction:column; gap:0.9rem;">
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
        <div style="font-size:13px; color:var(--text-secondary);">
          <strong>${escapeHtml(schema.label)}</strong> — ${visibleEntries.length} of ${items.length} entries shown.
        </div>
        ${searchBar}
      </div>

      <div style="padding:0.75rem; background:var(--bg-subtle); border-radius:var(--radius-sm); display:flex; flex-wrap:wrap; gap:0.55rem; align-items:flex-end;">
        ${addInputs}
        <button id="btn-tax-add-entry" class="btn btn-primary" type="button">+ Add Entry</button>
      </div>

      <div class="table-scroll">
        <table class="rules-table">
          <thead><tr>${headerCells}</tr></thead>
          <tbody>${rowCells || `<tr><td colspan="${schema.fields.length + 1}" style="text-align:center; padding:1.25rem; color:var(--text-muted);">No matching entries.</td></tr>`}</tbody>
        </table>
      </div>
    </div>
  `;

  if (schema.searchable) {
    document.getElementById('tax-tech-filter').addEventListener('input', (e) => {
      state.techSearchFilter = e.target.value;
      renderTaxonomiesPanel();
      const inp = document.getElementById('tax-tech-filter');
      if (inp) {
        inp.focus();
        inp.setSelectionRange(inp.value.length, inp.value.length);
      }
    });
  }

  const markTaxChanged = () => {
    state.taxonomiesDirty = JSON.stringify(state.taxonomies) !== JSON.stringify(state.originalTaxonomies);
    updateTaxonomyActionLinks();
    updateDirtyBanner();
    populatePipelineSigmaTargets();
    if (state.editingCollection) {
      renderEditorRuleCards();
      refreshLiveLintAndUrls();
    }
  };

  body.querySelectorAll('[data-tax-idx]').forEach((inp) => {
    inp.addEventListener('input', () => {
      const idx = Number(inp.dataset.taxIdx);
      const key = inp.dataset.taxField;
      const isList = inp.dataset.taxList === '1';
      state.taxonomies[sec][idx][key] = isList
        ? inp.value.split(',').map((s) => s.trim()).filter(Boolean)
        : inp.value;
      markTaxChanged();
    });
  });

  body.querySelectorAll('[data-tax-rm]').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.taxonomies[sec].splice(Number(btn.dataset.taxRm), 1);
      markTaxChanged();
      renderTaxonomiesPanel();
    });
  });

  document.getElementById('btn-tax-add-entry').addEventListener('click', () => {
    const newItem = {};
    body.querySelectorAll('[data-tax-add-field]').forEach((inp) => {
      const key = inp.dataset.taxAddField;
      const isList = inp.dataset.taxAddList === '1';
      newItem[key] = isList
        ? inp.value.split(',').map((s) => s.trim()).filter(Boolean)
        : inp.value.trim();
    });
    if (!newItem.value) {
      showToast('Enter a value before adding.');
      return;
    }
    state.taxonomies[sec] = state.taxonomies[sec] || [];
    state.taxonomies[sec].push(newItem);
    markTaxChanged();
    renderTaxonomiesPanel();
    showToast(`Added "${newItem.value}" to ${schema.label} (unsaved until proposed to GitHub).`);
  });
}

document.getElementById('btn-tax-save-local').addEventListener('click', async () => {
  if (state.staticMode) return;
  try {
    if (state.activeTaxSection === 'governance') {
      await apiFetch('/api/governance', {
        method: 'PUT',
        body: JSON.stringify({ governance: state.governance }),
      });
      state.originalGovernance = deepClone(state.governance);
      state.governanceDirty = false;
      showToast('Saved governance.yaml to local API.');
    } else {
      await apiFetch('/api/taxonomies', {
        method: 'PUT',
        body: JSON.stringify({ taxonomies: state.taxonomies }),
      });
      state.originalTaxonomies = deepClone(state.taxonomies);
      state.taxonomiesDirty = false;
      showToast('Saved taxonomies.yaml to local API.');
    }
    updateDirtyBanner();
  } catch (err) {
    showToast(`Save failed: ${err.message}`);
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
      </label>`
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
  copyText(buildClientExportText(), 'Copied flat joined export to clipboard.');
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

/* ---------------- VIEW 5: OCSF PIPELINE DEMO ---------------- */
function populatePipelineSigmaTargets() {
  const sel = document.getElementById('pipeline-sigma-target');
  const prev = sel.value;
  const targets = (state.taxonomies.rule_types || []).filter((rt) => rt.value !== 'Sigma');
  sel.innerHTML = `<option value="">Default Target Backend</option>` + targets
    .map((t) => `<option value="${escapeHtml(t.value)}">Sigma &rarr; ${escapeHtml(t.value)}${t.language ? ` (${escapeHtml(t.language)})` : ''}</option>`)
    .join('');
  if (prev) sel.value = prev;
}

function populatePipelineRuleDropdown() {
  const sel = document.getElementById('pipeline-rule-select');
  const rows = [];
  state.collections.forEach((c) => {
    (c.rules || []).forEach((r) => {
      rows.push(
        `<option value="${escapeHtml(r.rule_id)}">${escapeHtml(r.rule_id.slice(0, 8))}… (${escapeHtml(r.rule_type)} &middot; ${escapeHtml(r.result_mode)}) — ${escapeHtml(c.title)}</option>`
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
    mode_handler_result: handlers[r.result_mode] || { handler: 'custom_mode_handler', result_mode: r.result_mode },
  };
}

async function runPipelineSimulation() {
  const ruleId = document.getElementById('pipeline-rule-select').value;
  const targetBackend = document.getElementById('pipeline-sigma-target').value || null;
  const out = document.getElementById('pipeline-output-body');
  if (!ruleId) {
    out.innerHTML = `<div class="empty-state">Select a rule to preview execution.</div>`;
    return;
  }
  let res = null;
  if (!state.staticMode) {
    try {
      res = await apiFetch(`/api/execute/${encodeURIComponent(ruleId)}`, {
        method: 'POST',
        body: JSON.stringify({ target_backend: targetBackend }),
      });
    } catch (_) {}
  }
  if (!res) res = simulatePipelineClient(ruleId, targetBackend);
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

bootstrap();
