/**
 * Smart Firewall Manager — Frontend Logic
 * Handles all API calls, UI updates, and user interactions
 */

/* ══════════════════════════════════════════════
   API HELPER
══════════════════════════════════════════════ */
async function apiCall(endpoint, method = 'POST', body = null) {
  const opts = {
    method,
    headers: { 'Content-Type': 'application/json' }
  };
  if (body) opts.body = JSON.stringify(body);

  try {
    const res = await fetch(`/api/${endpoint}`, opts);
    const data = await res.json();
    return data;
  } catch (err) {
    return { success: false, output: `Network error: ${err.message}` };
  }
}

/* ══════════════════════════════════════════════
   TOAST NOTIFICATIONS
══════════════════════════════════════════════ */
let toastTimer = null;

function showToast(message, type = 'success') {
  const toast = document.getElementById('toast');
  const icon  = document.getElementById('toast-icon');
  const msg   = document.getElementById('toast-msg');

  toast.className = `toast ${type}`;
  icon.textContent = type === 'success' ? '✓' : '✗';
  msg.textContent = message;

  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toast.style.opacity = '0';
    setTimeout(() => { toast.className = 'toast hidden'; toast.style.opacity = '1'; }, 400);
  }, 3500);
}

/* ══════════════════════════════════════════════
   STATUS & RULES DISPLAY
══════════════════════════════════════════════ */
async function refreshStatus() {
  const statusEl = document.getElementById('status-output');
  const badge    = document.getElementById('ufw-badge');
  const badgeText = document.getElementById('ufw-status-text');
  const rulesList = document.getElementById('rules-list');
  const rulesEmpty = document.getElementById('rules-empty');
  const countBadge = document.getElementById('rules-count-badge');
  const ruleCount  = document.getElementById('rule-count');

  statusEl.textContent = 'Fetching firewall status...';

  const data = await apiCall('status', 'GET');

  if (!data.success && !data.active) {
    statusEl.textContent = data.output || data.status_output || 'Could not fetch status.';
    badge.className = 'stat-pill inactive';
    badgeText.textContent = 'UFW INACTIVE';
    return;
  }

  // Update status terminal
  statusEl.textContent = data.status_output || 'No status output.';

  // Update status badge
  if (data.active) {
    badge.className = 'stat-pill active';
    badgeText.textContent = 'UFW ACTIVE';
  } else {
    badge.className = 'stat-pill inactive';
    badgeText.textContent = 'UFW INACTIVE';
  }

  // Update rules list
  const rules = data.rules || [];
  countBadge.textContent = rules.length;
  ruleCount.textContent = `${rules.length} RULE${rules.length !== 1 ? 'S' : ''}`;

  if (rules.length === 0) {
    rulesList.classList.add('hidden');
    rulesEmpty.classList.remove('hidden');
  } else {
    rulesEmpty.classList.add('hidden');
    rulesList.classList.remove('hidden');
    rulesList.innerHTML = '';

    rules.forEach(r => {
      const item = document.createElement('div');
      item.className = 'rule-item';

      // Colorize ALLOW / DENY keywords
      let ruleHtml = escapeHtml(r.rule)
        .replace(/\bALLOW\b/g, '<span class="allow-kw">ALLOW</span>')
        .replace(/\bDENY\b/g,  '<span class="deny-kw">DENY</span>')
        .replace(/\bREJECT\b/g,'<span class="deny-kw">REJECT</span>');

      item.innerHTML = `
        <span class="rule-num">${r.number}</span>
        <span class="rule-text">${ruleHtml}</span>
        <button class="btn-delete" onclick="deleteRule(${r.number})" title="Delete rule #${r.number}">✕</button>
      `;
      rulesList.appendChild(item);
    });
  }
}

function escapeHtml(str) {
  return str.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/* ══════════════════════════════════════════════
   UFW ENABLE / DISABLE
══════════════════════════════════════════════ */
async function ufwAction(action) {
  const data = await apiCall(action, 'POST');
  showToast(data.output || (data.success ? `UFW ${action}d.` : 'Action failed.'), data.success ? 'success' : 'error');
  await refreshStatus();
}

/* ══════════════════════════════════════════════
   QUICK PROTOCOL TOGGLES
══════════════════════════════════════════════ */
async function quickAction(endpoint) {
  const data = await apiCall(endpoint, 'POST');
  const msg = data.message || data.output || (data.success ? 'Rule applied.' : 'Failed.');
  showToast(msg, data.success ? 'success' : 'error');
  await refreshStatus();
}

/* ══════════════════════════════════════════════
   IP MANAGEMENT
══════════════════════════════════════════════ */
async function ipAction(type) {
  const ip = document.getElementById('ip-input').value.trim();

  if (!ip) {
    showToast('Please enter an IP address.', 'error');
    document.getElementById('ip-input').focus();
    return;
  }

  const endpoint = type === 'allow' ? 'allow-ip' : 'block-ip';
  const data = await apiCall(endpoint, 'POST', { ip });
  const msg = data.message || data.output || (data.success ? 'Rule applied.' : 'Failed.');
  showToast(msg, data.success ? 'success' : 'error');

  if (data.success) {
    document.getElementById('ip-input').value = '';
  }
  await refreshStatus();
}

/* ══════════════════════════════════════════════
   CUSTOM PORT RULE
══════════════════════════════════════════════ */
async function portAction() {
  const port     = document.getElementById('port-input').value.trim();
  const protocol = document.getElementById('proto-select').value;
  const action   = document.getElementById('action-select').value;

  if (!port) {
    showToast('Please enter a port number.', 'error');
    document.getElementById('port-input').focus();
    return;
  }

  const portNum = parseInt(port);
  if (isNaN(portNum) || portNum < 1 || portNum > 65535) {
    showToast('Port must be between 1 and 65535.', 'error');
    return;
  }

  const data = await apiCall('port-action', 'POST', { port: portNum, protocol, action });
  const msg = data.message || data.output || (data.success ? 'Port rule applied.' : 'Failed.');
  showToast(msg, data.success ? 'success' : 'error');

  if (data.success) {
    document.getElementById('port-input').value = '';
  }
  await refreshStatus();
}

/* ══════════════════════════════════════════════
   DELETE RULE
══════════════════════════════════════════════ */
async function deleteRule(number) {
  const data = await apiCall('delete-rule', 'POST', { number });
  const msg = data.message || data.output || (data.success ? `Rule #${number} deleted.` : 'Delete failed.');
  showToast(msg, data.success ? 'success' : 'error');
  await refreshStatus();
}

/* ══════════════════════════════════════════════
   RESET UFW
══════════════════════════════════════════════ */
function confirmReset() {
  document.getElementById('confirm-overlay').classList.remove('hidden');
}
function closeConfirm() {
  document.getElementById('confirm-overlay').classList.add('hidden');
}
async function executeReset() {
  closeConfirm();
  const data = await apiCall('reset', 'POST');
  const msg = data.message || data.output || (data.success ? 'UFW reset complete.' : 'Reset failed.');
  showToast(msg, data.success ? 'success' : 'error');
  await refreshStatus();
}

/* ══════════════════════════════════════════════
   KEYBOARD SHORTCUTS
══════════════════════════════════════════════ */
document.addEventListener('keydown', e => {
  // Enter on IP input → block IP (most common action)
  if (e.key === 'Enter' && document.activeElement.id === 'ip-input') {
    ipAction('block');
  }
  // Enter on port input → apply rule
  if (e.key === 'Enter' && document.activeElement.id === 'port-input') {
    portAction();
  }
  // Escape → close confirm dialog
  if (e.key === 'Escape') closeConfirm();
});

/* ══════════════════════════════════════════════
   INIT
══════════════════════════════════════════════ */
document.addEventListener('DOMContentLoaded', () => {
  refreshStatus();

  // Auto-refresh every 30 seconds
  setInterval(refreshStatus, 30000);
});
