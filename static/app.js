// Multi-Protocol Proxy & Tunnel Web UI - Client Logic (v4.0)

let currentUserList = [];
let currentConfig = null;
let configRequest = 0;
let activeDeleteUsername = null;
let activeEditPwdUsername = null;
let toastTimer = null;

// ==========================================
// Theme Management (Light / Dark Mode)
// ==========================================
function setTheme(theme) {
  const root = document.documentElement;
  root.classList.toggle('light', theme === 'light');
  root.classList.toggle('dark', theme === 'dark');
  document.getElementById('panel-favicon').href = `/brand/icon-${theme}.png`;
  document.querySelectorAll('[data-theme-toggle]').forEach(button => {
    button.textContent = theme === 'dark' ? 'Light mode' : 'Dark mode';
  });
}

function toggleTheme() {
  const theme = document.documentElement.classList.contains('light') ? 'dark' : 'light';
  setTheme(theme);
  try { localStorage.setItem('mieru_theme', theme); } catch {}
}

// Early attach all window methods so onclick handlers never encounter undefined
window.toggleTheme = toggleTheme;
window.openModal = openModal;
window.closeModal = closeModal;
window.openAddUserModal = openAddUserModal;
window.openLogsModal = openLogsModal;
window.openSettingsModal = openSettingsModal;
window.reloadServices = reloadServices;
window.promptReloadServices = promptReloadServices;
window.logoutPanel = logoutPanel;
window.openNginxModal = openNginxModal;
window.loadNginxInfo = loadNginxInfo;
window.saveNginxConfig = saveNginxConfig;
window.nginxAction = nginxAction;
window.openConfigModal = openConfigModal;
window.openEditPasswordModal = openEditPasswordModal;
window.openDeleteModal = openDeleteModal;
window.openDnsModal = openDnsModal;
window.runDnsTest = runDnsTest;

// ==========================================
// Toast Notification Utility
// ==========================================
function showToast(message, type = 'info') {
  const toast = document.getElementById('toast');
  const msgEl = document.getElementById('toast-message');
  const iconEl = document.getElementById('toast-icon');

  if (!toast || !msgEl) return;

  msgEl.textContent = message;

  if (iconEl) {
    if (type === 'success') {
      iconEl.className = 'text-emerald-400 shrink-0';
      iconEl.innerHTML = '<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/></svg>';
    } else if (type === 'error') {
      iconEl.className = 'text-red-400 shrink-0';
      iconEl.innerHTML = '<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"/></svg>';
    } else {
      iconEl.className = 'text-blue-400 shrink-0';
      iconEl.innerHTML = '<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>';
    }
  }

  toast.classList.add('show');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toast.classList.remove('show');
  }, 3200);
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatBytes(bytes) {
  if (!bytes || bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function generatePassword(length = 12) {
  const charset = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let password = '';
  const bytes = new Uint8Array(length);
  while (password.length < length) {
    window.crypto.getRandomValues(bytes);
    for (const byte of bytes) {
      if (byte < 248 && password.length < length) password += charset[byte % charset.length];
    }
  }
  return password;
}

// ==========================================
// Universal Clipboard Helper (Mobile + Desktop)
// ==========================================
function fallbackCopyText(text) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.position = 'fixed';
  ta.style.top = '-9999px';
  ta.style.left = '-9999px';
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  ta.setSelectionRange(0, text.length);
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch (e) {
    ok = false;
  }
  document.body.removeChild(ta);
  return ok;
}

function copyToClipboard(text, message) {
  if (!text) {
    showToast('Nothing to copy', 'error');
    return;
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => {
      showToast(message || 'Copied to clipboard!', 'success');
    }).catch(() => {
      if (fallbackCopyText(text)) {
        showToast(message || 'Copied to clipboard!', 'success');
      } else {
        showToast('Failed to copy to clipboard', 'error');
      }
    });
  } else {
    if (fallbackCopyText(text)) {
      showToast(message || 'Copied to clipboard!', 'success');
    } else {
      showToast('Failed to copy to clipboard', 'error');
    }
  }
}

// ==========================================
// API Request Helper
// ==========================================
let csrfToken = '';

async function apiCall(endpoint, method = 'GET', data = null) {
  const options = {
    method,
    headers: {
      'Content-Type': 'application/json'
    },
    credentials: 'same-origin'
  };
  if (method !== 'GET' && csrfToken) options.headers['X-CSRF-Token'] = csrfToken;
  if (data || method === 'POST') {
    options.body = JSON.stringify(data || {});
  }

  const res = await fetch(endpoint, options);
  if (res.status === 401 && !endpoint.includes('/api/auth/me') && !endpoint.includes('/api/auth/login')) {
    csrfToken = '';
    showLoginView();
    throw new Error('Session expired. Please sign in again.');
  }
  const json = await res.json();
  if (!res.ok) {
    const error = new Error(json.error || 'Request failed (' + res.status + ')');
    error.status = res.status;
    throw error;
  }
  if (typeof json.csrf_token === 'string') csrfToken = json.csrf_token;
  if (endpoint === '/api/auth/logout') csrfToken = '';
  return json;
}

// ==========================================
// Auth Handling
// ==========================================
async function checkAuth() {
  try {
    const data = await apiCall('/api/auth/me');
    if (data.authenticated) {
      if (window.location.pathname === "/") {
        window.location.replace(data.panel_path);
        return;
      }
      showDashboardView();
      refreshDashboard();
    } else {
      showLoginView();
    }
  } catch (err) {
    showLoginView();
  }
}

function showLoginView() {
  document.querySelectorAll('.modal-overlay.active').forEach(modal => closeModal(modal.id));
  document.getElementById('login-view')?.classList.remove('hidden');
  document.getElementById('dashboard-view')?.classList.add('hidden');
}

function showDashboardView() {
  document.getElementById('login-view')?.classList.add('hidden');
  document.getElementById('dashboard-view')?.classList.remove('hidden');
}

// ==========================================
// Modal Controllers (Guaranteed CSS + Inline)
// ==========================================
const modalTriggers = new WeakMap();

function openModal(modalId) {
  const el = document.getElementById(modalId);
  if (!el) return;
  if (!el.classList.contains('active')) modalTriggers.set(el, document.activeElement);
  el.classList.remove('hidden');
  el.classList.add('active');
  el.setAttribute('role', 'dialog');
  el.setAttribute('aria-modal', 'true');
  const heading = el.querySelector('h2, h3');
  if (heading) {
    heading.id ||= modalId + '-heading';
    el.setAttribute('aria-labelledby', heading.id);
  }
  el.style.display = 'flex';
  el.style.opacity = '1';
  el.style.pointerEvents = 'auto';
  el.querySelector('.modal-close')?.focus();
}

function closeModal(modalId) {
  if (modalId === 'modal-config') clearConfigModal();
  if (modalId === 'modal-add-user') ++inboundRequest;
  const el = document.getElementById(modalId);
  if (!el?.classList.contains('active')) return;
  el.classList.remove('active');
  el.removeAttribute('aria-modal');
  modalTriggers.get(el)?.focus();
  modalTriggers.delete(el);
  el.style.opacity = '0';
  el.style.pointerEvents = 'none';
  setTimeout(() => {
    if (!el.classList.contains('active')) {
      el.style.display = '';
    }
  }, 180);
}

window.openModal = openModal;
window.closeModal = closeModal;

// ==========================================
// Dashboard Data Loaders
// ==========================================
async function refreshDashboard() {
  await Promise.all([loadStatus(), loadUsers()]);
}

let statusRequest = false;

function statusText(id, value) {
  document.getElementById(id).textContent = value;
}

async function loadStatus() {
  if (statusRequest) return;
  statusRequest = true;
  const cards = [...document.querySelectorAll('[data-service]')];
  try {
    const data = await apiCall('/api/status');
    document.querySelectorAll('[data-server-host]').forEach(element => {
      element.textContent = data.server_ip;
    });
    const bindings = data.port_bindings.map(port => (port.portRange || port.port) + '/' + port.protocol);
    let running = 0;
    for (const card of cards) {
      const service = data.services[card.dataset.service];
      const active = service.status === 'RUNNING';
      running += Number(active);
      card.dataset.state = active ? 'running' : 'offline';
      card.querySelector('.service-state').textContent = active ? 'Running' :
        (service.status.split(' / ')[0] || 'Unknown').toLowerCase();
      card.querySelector('small').textContent = [
        service.version,
        card.dataset.service === 'mieru' ? bindings.join(', ') : service.ports?.join(', '),
      ].filter(Boolean).join(' \u00b7 ');
    }
    statusText('status-summary', running + ' of ' + cards.length + ' services running');
    statusText('stat-ports', data.public_origin);
    statusText('stat-total-users', data.total_users);
    statusText('stat-active-conns', data.active_connections ?? '\u2014');
    statusText('stat-mtu', [data.mtu ? 'MTU ' + data.mtu : '', data.logging_level].filter(Boolean).join(' \u00b7 '));
    const down = data.download_bytes;
    const up = data.upload_bytes;
    statusText('stat-total-traffic', down == null || up == null ? '\u2014' : formatBytes(down + up));
    statusText('stat-traffic-split', down == null || up == null ? '' : '↓ ' + formatBytes(down) + ' \u00b7 ↑ ' + formatBytes(up));
  } catch {
    statusText('status-summary', 'Could not refresh service status. Retrying shortly.');
    for (const card of cards) {
      card.dataset.state = 'unknown';
      card.querySelector('.service-state').textContent = 'Unavailable';
    }
  } finally {
    statusRequest = false;
  }
}

function toggleUserMenu(username) {
  const menu = document.getElementById(`user-menu-${username}`);
  if (!menu) return;
  const isHidden = menu.classList.contains('hidden');
  closeAllUserMenus();
  if (isHidden) {
    menu.classList.remove('hidden');
  }
}

function closeAllUserMenus() {
  document.querySelectorAll('.user-menu-dropdown').forEach(m => m.classList.add('hidden'));
}

document.addEventListener('click', (e) => {
  if (!e.target.closest('button[data-action="toggle-menu"]') && !e.target.closest('.user-menu-dropdown')) {
    closeAllUserMenus();
  }
});

// Search & Sort State
let currentSearchQuery = '';
let currentSortOrder = 'name-asc';

function parseBytes(s) {
  if (!s || s === '-') return 0;
  s = s.trim().toUpperCase();
  const units = {
    'B': 1,
    'KIB': 1024, 'KB': 1000,
    'MIB': 1024*1024, 'MB': 1000*1000,
    'GIB': 1024*1024*1024, 'GB': 1000*1000*1000,
    'TIB': 1024*1024*1024*1024, 'TB': 1000*1000*1000*1000
  };
  for (const [u, mul] of Object.entries(units).sort((a,b) => b[0].length - a[0].length)) {
    if (s.endsWith(u)) {
      const val = parseFloat(s.slice(0, -u.length).trim());
      return isNaN(val) ? 0 : val * mul;
    }
  }
  const f = parseFloat(s);
  return isNaN(f) ? 0 : f;
}

function getFilteredAndSortedUsers() {
  let list = [...currentUserList];
  if (currentSearchQuery) {
    const q = currentSearchQuery.toLowerCase();
    list = list.filter(u =>
      (u.name && u.name.toLowerCase().includes(q)) ||
      (u.notes && u.notes.toLowerCase().includes(q))
    );
  }

  list.sort((a, b) => {
    switch (currentSortOrder) {
      case 'name-asc':
        return (a.name || '').localeCompare(b.name || '');
      case 'name-desc':
        return (b.name || '').localeCompare(a.name || '');
      case 'last-seen':
        return (b.last_active || '').localeCompare(a.last_active || '');
      case 'traffic-high': {
        const trafficA = parseBytes(a.day30_down) + parseBytes(a.day30_up);
        const trafficB = parseBytes(b.day30_down) + parseBytes(b.day30_up);
        return trafficB - trafficA;
      }
      case 'traffic-low': {
        const trafficA = parseBytes(a.day30_down) + parseBytes(a.day30_up);
        const trafficB = parseBytes(b.day30_down) + parseBytes(b.day30_up);
        return trafficA - trafficB;
      }
      default:
        return 0;
    }
  });

  return list;
}

function updateUsersView() {
  const users = getFilteredAndSortedUsers();
  renderUsers(users);
}

async function loadUsers() {
  try {
    const data = await apiCall('/api/users');
    currentUserList = data.users || [];
    updateUsersView();
  } catch (err) {
    if (!currentUserList.length) {
      statusText('users-state', 'Could not load users');
      statusText('users-state-hint', 'Refresh the page to retry.');
    }
    showToast('Failed to load users: ' + err.message, 'error');
  }
}

function renderUsers(users) {
  const cardsGrid = document.getElementById('users-cards-grid');
  const tbody = document.getElementById('users-table-body');
  const mobileList = document.getElementById('users-mobile-list');
  const emptyPlaceholder = document.getElementById('empty-users');

  if (cardsGrid) cardsGrid.innerHTML = '';
  if (tbody) tbody.innerHTML = '';
  if (mobileList) mobileList.innerHTML = '';

  if (!users || users.length === 0) {
    statusText('users-state', currentSearchQuery ? 'No matching users' : 'No users yet');
    statusText('users-state-hint', currentSearchQuery ? 'Try a different search.' : 'Add a user to create a private subscription.');
    emptyPlaceholder.classList.remove('hidden');
    return;
  } else {
    emptyPlaceholder?.classList.add('hidden');
  }

  users.forEach(u => {
    const safeName = escapeHtml(u.name);
    const safeNotes = escapeHtml(u.notes || '');

    // Responsive User Card
    if (cardsGrid || mobileList) {
      const card = document.createElement('div');
      card.className = 'glass-card p-4 sm:p-5 space-y-3.5 relative flex flex-col justify-between';
      card.innerHTML = `
        <div class="space-y-3">
          <!-- Card Header: Avatar, Name, Notes, Status, Kebab Menu -->
          <div class="flex items-center justify-between gap-2">
            <div class="flex items-center gap-3 min-w-0">
              <div class="w-10 h-10 rounded-xl bg-blue-500/10 border border-blue-500/20 text-blue-400 flex items-center justify-center font-bold font-mono text-base shrink-0">
                ${safeName.substring(0, 1).toUpperCase()}
              </div>
              <div class="min-w-0">
                <div class="flex items-center gap-2">
                  <span class="font-bold text-white text-base font-mono truncate">${safeName}</span>
                  <span class="px-2 py-0.5 rounded-full text-xs font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 shrink-0">Active</span>
                </div>
                <div class="text-xs text-slate-400 truncate mt-0.5">${safeNotes ? safeNotes + ' &bull; ' : ''}Last: ${escapeHtml(u.last_active)}</div>
              </div>
            </div>

            <!-- "⋯" Kebab Menu (Delete user moved here away from Share/Edit) -->
            <div class="relative shrink-0">
              <button type="button" data-action="toggle-menu" data-user="${safeName}" aria-label="More actions for ${safeName}" class="min-touch w-9 h-9 min-h-[44px] min-w-[44px] rounded-xl bg-slate-800/80 hover:bg-slate-700 active:bg-slate-600 text-slate-300 flex items-center justify-center text-lg font-bold transition cursor-pointer">
                ⋯
              </button>
              <div id="user-menu-${safeName}" class="user-menu-dropdown absolute right-0 top-full mt-1.5 w-44 bg-slate-900 border border-slate-700 rounded-xl shadow-2xl py-1.5 z-30 hidden">
                <button type="button" data-action="delete" data-user="${safeName}" aria-label="Delete user ${safeName}" class="min-touch w-full px-3.5 py-2.5 text-left text-xs font-semibold text-red-400 hover:bg-red-500/10 flex items-center gap-2 transition cursor-pointer">
                  <svg class="w-4 h-4 pointer-events-none shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/></svg>
                  <span>Delete User</span>
                </button>
              </div>
            </div>
          </div>

          ${u.sync_pending ? `<button type="button" data-action="sync" data-user="${safeName}" title="${escapeHtml((u.sync_errors || []).join(", "))}" class="rounded-lg bg-amber-900/60 p-2 text-xs text-amber-200">Retry service synchronization</button>` : ''}
          <!-- Usage 1D / 7D / 30D Stats: Labelled, Aligned, >= 12px -->
          <div class="grid grid-cols-3 gap-2 text-center text-xs">
            <div class="p-2.5 bg-slate-900/50 rounded-xl border border-slate-800">
              <div class="text-slate-400 font-semibold uppercase text-xs tracking-wide">1 Day</div>
              <div class="font-mono text-slate-200 font-bold mt-1 text-xs truncate" title="${escapeHtml(u.day1_down)} down">
                ↓ ${escapeHtml(u.day1_down)}
              </div>
              <div class="font-mono text-slate-400 text-xs truncate mt-0.5" title="${escapeHtml(u.day1_up)} up">
                ↑ ${escapeHtml(u.day1_up)}
              </div>
            </div>
            <div class="p-2.5 bg-slate-900/50 rounded-xl border border-slate-800">
              <div class="text-slate-400 font-semibold uppercase text-xs tracking-wide">7 Days</div>
              <div class="font-mono text-slate-200 font-bold mt-1 text-xs truncate" title="${escapeHtml(u.day7_down)} down">
                ↓ ${escapeHtml(u.day7_down)}
              </div>
              <div class="font-mono text-slate-400 text-xs truncate mt-0.5" title="${escapeHtml(u.day7_up)} up">
                ↑ ${escapeHtml(u.day7_up)}
              </div>
            </div>
            <div class="p-2.5 bg-slate-900/50 rounded-xl border border-slate-800">
              <div class="text-slate-400 font-semibold uppercase text-xs tracking-wide">30 Days</div>
              <div class="font-mono text-slate-200 font-bold mt-1 text-xs truncate" title="${escapeHtml(u.day30_down)} down">
                ↓ ${escapeHtml(u.day30_down)}
              </div>
              <div class="font-mono text-slate-400 text-xs truncate mt-0.5" title="${escapeHtml(u.day30_up)} up">
                ↑ ${escapeHtml(u.day30_up)}
              </div>
            </div>
          </div>
        </div>

        <!-- Touch Actions: Share & Edit (44px min-touch) -->
        <div class="grid grid-cols-2 gap-2.5 pt-2">
          <button type="button" data-action="config" data-user="${safeName}" aria-label="Share and configure profile for ${safeName}" class="min-touch py-2.5 px-3 min-h-[44px] bg-emerald-600 hover:bg-emerald-500 active:bg-emerald-700 text-white rounded-xl text-xs sm:text-sm font-semibold shadow-md flex items-center justify-center gap-1.5 transition cursor-pointer">
            <svg class="w-4 h-4 pointer-events-none shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8.684 13.342C8.886 12.938 9 12.482 9 12c0-.482-.114-.938-.316-1.342m0 2.684a3 3 0 110-2.684m0 2.684l6.632 3.316m-6.632-6l6.632-3.316m0 0a3 3 0 105.367-2.684 3 3 0 00-5.367 2.684zm0 9.316a3 3 0 105.368 2.684 3 3 0 00-5.368-2.684z"/></svg>
            <span class="pointer-events-none">Share</span>
          </button>
          <button type="button" data-action="edit-pwd" data-user="${safeName}" aria-label="Edit password and notes for ${safeName}" class="min-touch py-2.5 px-3 min-h-[44px] bg-slate-800 hover:bg-slate-700 active:bg-slate-600 text-amber-400 border border-slate-700 rounded-xl text-xs sm:text-sm font-semibold flex items-center justify-center gap-1.5 transition cursor-pointer">
            <svg class="w-4 h-4 pointer-events-none shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z"/></svg>
            <span class="pointer-events-none">Edit</span>
          </button>
        </div>
      `;
      if (cardsGrid) cardsGrid.appendChild(card);
      else if (mobileList) mobileList.appendChild(card);
    }
  });
}

// Delegated click handler for user actions (Cards & Table)
async function handleUserActionClick(e) {
  const btn = e.target.closest('button[data-action]');
  if (!btn) return;
  const action = btn.getAttribute('data-action');
  const username = btn.getAttribute('data-user');
  if (!username) return;

  if (action === 'config') {
    closeAllUserMenus();
    openConfigModal(username, selectedServiceTab);
    selectedServiceTab = 'sub';
  } else if (action === 'edit-pwd') {
    closeAllUserMenus();
    openEditPasswordModal(username);
  } else if (action === 'delete') {
    closeAllUserMenus();
    openDeleteModal(username);
  } else if (action === 'sync') {
    btn.disabled = true;
    try {
      const res = await apiCall(userEndpoint(username, '/sync'), 'POST', {});
      showToast(res.message, 'success');
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      btn.disabled = false;
      await loadUsers();
    }
  } else if (action === 'toggle-menu') {
    toggleUserMenu(username);
  }
}

// ==========================================
// Top Toolbar Global Functions
// ==========================================
let inboundRequest = 0;

async function openAddUserModal() {
  document.getElementById('form-add-user')?.reset();
  const pwdEl = document.getElementById('add-password');
  if (pwdEl) pwdEl.value = generatePassword(12);
  const request = ++inboundRequest;
  const options = document.getElementById('inbound-options');
  const submit = document.getElementById('btn-submit-add-user');
  options.replaceChildren();
  submit.disabled = true;
  statusText('inbound-state', 'Loading inbounds...');
  openModal('modal-add-user');
  try {
    const result = await apiCall('/api/inbounds');
    if (request !== inboundRequest) return;
    for (const inbound of result.inbounds) {
      const label = document.createElement('label');
      const checkbox = document.createElement('input');
      checkbox.type = 'checkbox';
      checkbox.name = 'inbounds';
      checkbox.value = inbound.id;
      checkbox.disabled = !inbound.available;
      label.append(checkbox, inbound.label + (inbound.available ? '' : ' (unavailable)'));
      options.append(label);
    }
    const ready = result.inbounds.some(inbound => inbound.available);
    statusText('inbound-state', ready ? 'Choose at least one inbound.' : 'No managed inbounds are available.');
    submit.disabled = !ready;
  } catch (error) {
    if (request === inboundRequest) statusText('inbound-state', 'Could not load inbounds. Reopen this dialog to retry.');
  }
}

function promptReloadServices() {
  openModal('modal-reload');
}

async function openLogsModal() {
  openModal('modal-logs');
  await loadLogs();
}

async function openSettingsModal() {
  openModal('modal-settings');
  try {
    const res = await apiCall('/api/settings');
    document.getElementById('settings-admin-username').value = res.admin_username || 'admin';
    document.getElementById('settings-admin-password').value = '';
    document.getElementById('settings-current-password').value = '';
    document.getElementById('settings-server-override').value = res.server_host_override || '';
    document.getElementById('settings-origin').textContent = 'Panel origin \u00b7 ' + res.public_origin;
    const pathEl = document.getElementById('settings-panel-path');
    if (pathEl) pathEl.value = res.panel_path || '/portal';
    const tokenInput = document.getElementById('settings-api-token');
    if (tokenInput) tokenInput.value = res.api_token || '';
  } catch (err) {
    showToast('Failed to load settings: ' + err.message, 'error');
  }
}

async function reloadServices() {
  const btn = document.getElementById('btn-reload');
  if (btn) btn.disabled = true;
  showToast('Reloading all proxy & tunnel services...', 'info');
  try {
    const res = await apiCall('/api/server/reload', 'POST');
    showToast(res.message || 'Services reloaded!', 'success');
    await refreshDashboard();
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function logoutPanel() {
  try {
    await apiCall('/api/auth/logout', 'POST', {});
  } catch (err) {
    showToast('Could not sign out: ' + err.message, 'error');
    return;
  }
  window.location.replace('/');
}

// ==========================================
// Nginx & Certbot Manager Modal
// ==========================================
async function openNginxModal() {
  openModal('modal-nginx');
  await loadNginxInfo();
}

async function loadNginxInfo() {
  const editor = document.getElementById('nginx-config-editor');
  const badge = document.getElementById('nginx-status-badge');
  try {
    const res = await apiCall('/api/nginx/info');
    if (badge) {
      badge.textContent = res.nginx_status;
      badge.className = res.nginx_status === 'RUNNING'
        ? 'px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-400 font-mono font-bold'
        : 'px-2 py-0.5 rounded bg-red-500/20 text-red-400 font-mono font-bold';
    }
    editor.value = res.config_content;
    editor.readOnly = !res.can_edit;
    document.getElementById('btn-save-nginx-config').disabled = !res.can_edit;
    document.getElementById('btn-nginx-reload').disabled = res.nginx_status !== 'RUNNING';
    document.getElementById('btn-nginx-certbot').disabled = !res.certbot_version;
    statusText('nginx-ui-status', res.nginx_ui_status);
    const tlsStatus = document.getElementById('nginx-tls-status');
    tlsStatus.textContent = res.ssl_info ? 'Configured' : 'Unavailable';
    tlsStatus.title = res.ssl_info || '';
  } catch (err) {
    showToast('Failed to load Nginx info: ' + err.message, 'error');
  }
}

async function saveNginxConfig() {
  const editor = document.getElementById('nginx-config-editor');
  const outBox = document.getElementById('nginx-action-output');
  if (!editor) return;

  try {
    const res = await apiCall('/api/nginx/save', 'POST', { config_content: editor.value });
    showToast(res.message || 'Nginx config saved and reloaded!', 'success');
    if (outBox) {
      outBox.textContent = res.message;
      outBox.classList.remove('hidden');
    }
  } catch (err) {
    showToast(err.message, 'error');
    if (outBox) {
      outBox.textContent = 'Error: ' + err.message;
      outBox.classList.remove('hidden');
    }
  }
}

async function nginxAction(action) {
  const outBox = document.getElementById('nginx-action-output');
  if (outBox) {
    outBox.textContent = 'Running ' + action + '...';
    outBox.classList.remove('hidden');
  }
  try {
    const res = await apiCall('/api/nginx/action', 'POST', { action });
    showToast('Nginx action completed!', 'success');
    if (outBox) {
      outBox.textContent = res.output || res.message;
    }
    await loadNginxInfo();
  } catch (err) {
    showToast(err.message, 'error');
    if (outBox) {
      outBox.textContent = 'Error: ' + err.message;
    }
  }
}

window.openAddUserModal = openAddUserModal;
window.openLogsModal = openLogsModal;
window.openSettingsModal = openSettingsModal;
window.reloadServices = reloadServices;
window.promptReloadServices = promptReloadServices;
window.logoutPanel = logoutPanel;
window.openNginxModal = openNginxModal;
window.loadNginxInfo = loadNginxInfo;
window.saveNginxConfig = saveNginxConfig;
window.nginxAction = nginxAction;

// ==========================================
// Config & Share Modal (Universal Multi-Protocol)
// ==========================================
function userEndpoint(username, suffix = '') {
  const user = currentUserList.find(entry => entry.name === username);
  if (!user?.id) throw new Error('User not found');
  return '/api/users/' + encodeURIComponent(user.id) + suffix;
}

function clearConfigModal() {
  currentConfig = null;
  ++configRequest;
  const contentIds = [
    'config-singbox-json', 'config-mieru-json', 'config-clash-yaml', 'config-client-json',
    'config-smtp-yaml', 'tunnel-user-display', 'tunnel-pass-display',
    'config-sshuttle-cmd-22', 'config-sshuttle-cmd-2222', 'sub-qr-container',
  ];
  for (const id of contentIds) document.getElementById(id)?.replaceChildren();
  const link = document.getElementById('config-sub-link');
  if (link) link.value = '';
  for (const id of ['btn-open-sub-web', 'btn-download-smtp-zip', 'btn-open-wa-link']) {
    const link = document.getElementById(id);
    link.hidden = true;
    link.removeAttribute('href');
  }
  for (const id of ['btn-copy-sub-link', 'btn-revoke-subscription']) {
    const button = document.getElementById(id);
    if (button) button.disabled = true;
  }
}

async function openConfigModal(username, initialTab = 'sub') {
  clearConfigModal();
  const request = configRequest;
  const unameEl = document.getElementById('config-modal-username');
  if (unameEl) unameEl.textContent = username;
  openModal('modal-config');

  switchTab(initialTab || 'sub');

  try {
    const res = await apiCall(userEndpoint(username, '/config'));
    if (request !== configRequest) return;
    currentConfig = res.config;
    const formats = {
      multi: currentConfig.singbox_json, simple: currentConfig.client_json, json: currentConfig.client_json,
      clash: currentConfig.clash_yaml, smtp: currentConfig.smtp_tunnel,
      tunnel: currentConfig.http_injector, sshuttle: currentConfig.sshuttle,
    };
    for (const [tab, available] of Object.entries(formats)) {
      document.getElementById('tab-btn-' + tab).hidden = !available;
    }
    switchTab(initialTab in formats && !formats[initialTab] ? 'sub' : initialTab);

    // 0. Universal Subscription
    if (currentConfig.subscription) {
      const subLinkEl = document.getElementById('config-sub-link');
      if (subLinkEl) subLinkEl.value = currentConfig.subscription.url;

      const btnOpenSubWeb = document.getElementById('btn-open-sub-web');
      if (btnOpenSubWeb) {
        btnOpenSubWeb.hidden = !currentConfig.subscription.url;
        if (!btnOpenSubWeb.hidden) btnOpenSubWeb.href = currentConfig.subscription.url;
      }
      document.getElementById('btn-copy-sub-link').disabled = !currentConfig.subscription.url;
      document.getElementById('btn-revoke-subscription').disabled = !currentConfig.subscription.url;

      const subQrContainer = document.getElementById('sub-qr-container');
      if (subQrContainer) subQrContainer.replaceChildren();
      if (subQrContainer && currentConfig.subscription.url && typeof QRCode !== 'undefined') {
        new QRCode(subQrContainer, {
          text: currentConfig.subscription.url,
          width: 165,
          height: 165,
          colorDark: '#000000',
          colorLight: '#ffffff',
          correctLevel: QRCode.CorrectLevel.M
        });
      }
    }

    document.getElementById('config-singbox-json').textContent = currentConfig.singbox_json;
    document.getElementById('config-mieru-json').textContent = currentConfig.client_json;

    // 1.5 WhatsApp Proxy
    if (currentConfig.whatsapp_proxy) {
      const wa = currentConfig.whatsapp_proxy;
      const waLinkEl = document.getElementById('config-wa-link');
      if (waLinkEl) waLinkEl.textContent = wa.wa_link || '';
      const waHostEl = document.getElementById('wa-host-display');
      if (waHostEl) waHostEl.textContent = wa.host || '\u2014';
      const btnOpenWa = document.getElementById('btn-open-wa-link');
      if (wa.wa_link) {
        btnOpenWa.href = wa.wa_link;
        btnOpenWa.hidden = false;
      }

      const waQrContainer = document.getElementById('wa-qr-container');
      if (waQrContainer && wa.wa_link && typeof QRCode !== 'undefined') {
        waQrContainer.innerHTML = '';
        new QRCode(waQrContainer, {
          text: wa.wa_link,
          width: 155,
          height: 155,
          colorDark: '#000000',
          colorLight: '#ffffff',
          correctLevel: QRCode.CorrectLevel.M
        });
      }
    }

    // 2. HTTP Injector & NPV Tunnel Info
    if (currentConfig.http_injector) {
      const h = currentConfig.http_injector;
      const hostEl = document.getElementById('tunnel-host-display');
      if (hostEl) hostEl.textContent = h.host || '\u2014';
      const userEl = document.getElementById('tunnel-user-display');
      if (userEl) userEl.textContent = h.username || username;
      const passEl = document.getElementById('tunnel-pass-display');
      if (passEl) passEl.textContent = h.password || '••••••••';
      const payloadEl = document.getElementById('tunnel-payload-display');
      if (payloadEl) payloadEl.textContent = h.payload || '';
    }

    const clashYamlEl = document.getElementById('config-clash-yaml');
    if (clashYamlEl) clashYamlEl.textContent = currentConfig.clash_yaml || '';

    const clientJsonEl = document.getElementById('config-client-json');
    if (clientJsonEl) clientJsonEl.textContent = currentConfig.client_json || '';

    // 4. sshuttle
    if (currentConfig.sshuttle) {
      const s22 = document.getElementById('config-sshuttle-cmd-22');
      if (s22) s22.textContent = currentConfig.sshuttle.cmd_22 || '';
      const s2222 = document.getElementById('config-sshuttle-cmd-2222');
      if (s2222) s2222.textContent = currentConfig.sshuttle.cmd_2222 || '';
    }

    // 5. SMTP Tunnel
    if (currentConfig.smtp_tunnel) {
      const smtpCmd = document.getElementById('config-smtp-cmd');
      if (smtpCmd) smtpCmd.textContent = currentConfig.smtp_tunnel.run_cmd || '';
      const smtpYaml = document.getElementById('config-smtp-yaml');
      if (smtpYaml) smtpYaml.textContent = currentConfig.smtp_tunnel.client_yaml || '';
      const downloadZip = document.getElementById('btn-download-smtp-zip');
      if (currentConfig.smtp_tunnel.download_url) {
        downloadZip.href = currentConfig.smtp_tunnel.download_url;
        downloadZip.hidden = false;
      }
    }

  } catch (err) {
    showToast('Failed to generate configuration: ' + err.message, 'error');
  }
}

function switchTab(tab) {
  const tabs = ['sub', 'multi', 'whatsapp', 'tunnel', 'clash', 'sshuttle', 'smtp', 'simple', 'json'];
  tabs.forEach(t => {
    const btn = document.getElementById(`tab-btn-${t}`);
    const content = document.getElementById(`tab-content-${t}`);
    if (btn && content) {
      if (t === tab) {
        btn.className = 'px-3 py-2 text-blue-400 border-b-2 border-blue-500 font-semibold whitespace-nowrap flex items-center gap-1.5';
        content.classList.remove('hidden');
      } else {
        btn.className = 'px-3 py-2 text-slate-400 hover:text-slate-200 whitespace-nowrap flex items-center gap-1.5';
        content.classList.add('hidden');
      }
    }
  });
}

// ==========================================
// Edit Password / Notes & Delete User Modals
// ==========================================
function openEditPasswordModal(username) {
  activeEditPwdUsername = username;
  const el = document.getElementById('edit-pwd-username');
  if (el) el.textContent = username;

  const userObj = currentUserList.find(u => u.name === username);
  const pwdInput = document.getElementById('edit-new-password');
  if (pwdInput) {
    pwdInput.value = '';
    pwdInput.type = 'password';
  }
  const toggleBtn = document.querySelector('.btn-toggle-pwd[data-target="edit-new-password"]');
  if (toggleBtn) {
    toggleBtn.textContent = '👁️';
    toggleBtn.setAttribute('aria-label', 'Toggle password visibility');
  }

  const notesInput = document.getElementById('edit-user-notes');
  if (notesInput) notesInput.value = (userObj && userObj.notes) ? userObj.notes : '';

  openModal('modal-edit-pwd');
}

function openDeleteModal(username) {
  activeDeleteUsername = username;
  const el = document.getElementById('delete-username-display');
  if (el) el.textContent = username;
  openModal('modal-delete');
}

window.openConfigModal = openConfigModal;
window.openEditPasswordModal = openEditPasswordModal;
window.openDeleteModal = openDeleteModal;

// ==========================================
// Logs & DNS Shield Modals
// ==========================================
async function loadLogs() {
  const container = document.getElementById('logs-container');
  if (!container) return;
  container.textContent = 'Fetching logs...';
  try {
    const res = await apiCall('/api/logs');
    container.textContent = res.logs || 'No recent logs.';
    container.scrollTop = container.scrollHeight;
  } catch (err) {
    container.textContent = 'Failed to load logs: ' + err.message;
  }
}

function openDnsModal() {
  openModal('modal-dns');
}

async function runDnsTest() {
  const button = document.getElementById('btn-run-dns-test');
  button.disabled = true;
  statusText('dns-test-result', 'Checking the server resolver...');
  try {
    const result = await apiCall('/api/dns/test');
    const encrypted = result.encrypted_transport === true ? 'Encrypted transport reported.' :
      result.encrypted_transport === false ? 'Unencrypted transport reported.' : 'Transport encryption unavailable.';
    statusText('dns-test-result', result.resolved
      ? 'Resolved ' + result.test_query + '. ' + encrypted
      : 'The server could not resolve ' + result.test_query + '.');
  } catch (error) {
    statusText('dns-test-result', error.message);
  } finally {
    button.disabled = false;
  }
}

let selectedServiceTab = 'sub';

// Initialize All Event Listeners on DOM Ready
// ==========================================
document.addEventListener('DOMContentLoaded', () => {
  if (window.location.search) {
    try {
      window.history.replaceState({}, document.title, window.location.pathname);
    } catch (_) {}
  }
  setTheme(document.documentElement.classList.contains("light") ? "light" : "dark");
  checkAuth();

  // Delegated User Table & Mobile Card clicks
  document.getElementById('users-table-body')?.addEventListener('click', handleUserActionClick);
  document.getElementById('users-mobile-list')?.addEventListener('click', handleUserActionClick);
  document.getElementById('users-cards-grid')?.addEventListener('click', handleUserActionClick);

  // Direct Event Listeners for Toolbar and Action Buttons
  document.getElementById('btn-add-user')?.addEventListener('click', openAddUserModal);
  document.getElementById('btn-settings')?.addEventListener('click', openSettingsModal);
  document.getElementById('btn-logs')?.addEventListener('click', openLogsModal);
  document.getElementById('btn-reload')?.addEventListener('click', promptReloadServices);
  document.getElementById('btn-logout')?.addEventListener('click', logoutPanel);
  document.getElementById('btn-nginx-ui')?.addEventListener('click', openNginxModal);
  document.getElementById('btn-dns-shield')?.addEventListener('click', openDnsModal);
  document.querySelectorAll('[data-theme-toggle]').forEach(button => button.addEventListener('click', toggleTheme));
  document.getElementById('btn-run-dns-test').addEventListener('click', runDnsTest);
  document.getElementById('btn-nginx-refresh').addEventListener('click', loadNginxInfo);
  document.getElementById('btn-nginx-reload').addEventListener('click', () => nginxAction('reload'));
  document.getElementById('btn-nginx-certbot').addEventListener('click', () => nginxAction('certbot_check'));
  document.getElementById('btn-save-nginx-config').addEventListener('click', saveNginxConfig);

  // Interactive Service Cards (Mieru, Sing-box, WhatsApp, SSH, SMTP)
  document.querySelectorAll('[data-service-tab]').forEach(card => {
    card.addEventListener('click', () => {
      const targetTab = card.getAttribute('data-service-tab') || 'sub';
      if (currentUserList.length === 1) {
        openConfigModal(currentUserList[0].name, targetTab);
      } else if (!currentUserList.length) {
        showToast('Add a user to view connection settings.', 'info');
        openAddUserModal();
      } else {
        selectedServiceTab = targetTab;
        document.getElementById('user-search').focus();
        showToast('Choose Share on a user to open these settings.', 'info');
      }
    });
  });

  // Search filter
  document.getElementById('user-search')?.addEventListener('input', (e) => {
    currentSearchQuery = e.target.value.trim();
    updateUsersView();
  });

  // Sort selector
  document.getElementById('user-sort')?.addEventListener('change', (e) => {
    currentSortOrder = e.target.value;
    updateUsersView();
  });

  document.addEventListener('keydown', event => {
    const modal = [...document.querySelectorAll('.modal-overlay.active')].at(-1);
    if (!modal) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      closeModal(modal.id);
    } else if (event.key === 'Tab') {
      const controls = [...modal.querySelectorAll('button, input, select, textarea, a[href]')]
        .filter(control => !control.disabled && control.getClientRects().length);
      const first = controls[0];
      const last = controls.at(-1);
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last?.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first?.focus();
      }
    }
  });

  document.addEventListener('submit', event => {
    const invalid = event.target.querySelector(':invalid');
    if (!invalid) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    invalid.setAttribute('aria-invalid', 'true');
    invalid.focus();
    showToast(invalid.validationMessage, 'error');
  }, true);
  document.addEventListener('input', event => {
    if (event.target.validity?.valid) event.target.removeAttribute('aria-invalid');
  });

  // Modal Close Buttons & Backdrop Click
  document.querySelectorAll('.modal-close').forEach(btn => {
    btn.addEventListener('click', (e) => {
      const modal = e.target.closest('.modal-overlay');
      if (modal && modal.id) closeModal(modal.id);
    });
  });

  window.addEventListener('click', (e) => {
    if (e.target.classList.contains('modal-overlay') && e.target.id) {
      closeModal(e.target.id);
    }
  });

  document.getElementById('btn-gen-pwd')?.addEventListener('click', () => {
    const pwdEl = document.getElementById('add-password');
    if (pwdEl) pwdEl.value = generatePassword(12);
  });

  document.getElementById('form-add-user')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = document.getElementById('add-username').value.trim();
    const password = document.getElementById('add-password').value;
    const notes = document.getElementById('add-notes').value.trim();

    const submitBtn = document.getElementById('btn-submit-add-user');

    const inbounds = [...e.currentTarget.querySelectorAll('input[name="inbounds"]:checked')]
      .map(input => input.value);
    if (!inbounds.length) {
      statusText('inbound-state', 'Select at least one inbound.');
      e.currentTarget.querySelector('input[name="inbounds"]:enabled')?.focus();
      return;
    }

    // Enforce password strength: >= 10 characters
    if (!password || password.length < 10) {
      showToast('Password must be at least 10 characters long', 'error');
      return;
    }

    submitBtn.disabled = true;
    submitBtn.innerHTML = '<span class="animate-spin">⏳</span> Saving...';

    try {
      const res = await apiCall('/api/users', 'POST', { name, password, notes, inbounds });
      showToast(res.message, 'success');
      closeModal('modal-add-user');
      await refreshDashboard();
      openConfigModal(name, 'sub');
    } catch (err) {
      showToast(err.message, 'error');
      if (err.status === 503) {
        closeModal('modal-add-user');
        await loadUsers();
      }
    } finally {
      submitBtn.disabled = false;
      submitBtn.innerHTML = '<span>Create User</span>';
    }
  });

  // Config Modal Tabs
  ['sub', 'multi', 'whatsapp', 'tunnel', 'clash', 'sshuttle', 'smtp', 'simple', 'json'].forEach(t => {
    document.getElementById(`tab-btn-${t}`)?.addEventListener('click', () => switchTab(t));
  });

  // Copy Buttons inside Config Modal
  document.getElementById('btn-copy-sub-link')?.addEventListener('click', () => {
    const text = document.getElementById('config-sub-link')?.value;
    copyToClipboard(text, 'Universal subscription URL copied!');
  });

  document.getElementById('btn-copy-wa-link')?.addEventListener('click', () => {
    const text = currentConfig?.whatsapp_proxy?.wa_link || document.getElementById('config-wa-link')?.textContent;
    copyToClipboard(text, 'WhatsApp Proxy link copied!');
  });

  document.getElementById('btn-copy-tunnel-host')?.addEventListener('click', () => {
    const text = document.getElementById('tunnel-host-display')?.textContent;
    copyToClipboard(text, 'SSH Host copied!');
  });

  document.getElementById('btn-copy-tunnel-user')?.addEventListener('click', () => {
    const text = document.getElementById('tunnel-user-display')?.textContent;
    copyToClipboard(text, 'SSH Username copied!');
  });

  document.getElementById('btn-copy-tunnel-pass')?.addEventListener('click', () => {
    const text = document.getElementById('tunnel-pass-display')?.textContent;
    copyToClipboard(text, 'SSH Password copied!');
  });

  document.getElementById('btn-copy-tunnel-payload')?.addEventListener('click', () => {
    const text = currentConfig?.http_injector?.payload || document.getElementById('tunnel-payload-display')?.textContent;
    copyToClipboard(text, 'HTTP Injector payload copied!');
  });

  document.getElementById('btn-copy-singbox')?.addEventListener('click', () => {
    copyToClipboard(currentConfig?.singbox_json, 'sing-box outbounds copied');
  });
  document.getElementById('btn-copy-mieru')?.addEventListener('click', () => {
    copyToClipboard(currentConfig?.client_json, 'Mieru configuration copied');
  });
  for (const action of ['rotate', 'revoke']) {
    document.getElementById('btn-' + action + '-subscription')?.addEventListener('click', async () => {
      const username = currentConfig?.username;
      if (!username || !window.confirm('The previous subscription link will stop working. Continue?')) return;
      try {
        await apiCall(userEndpoint(username, '/subscription'), 'POST', { action });
        await openConfigModal(username);
      } catch (err) {
        showToast(err.message, 'error');
      }
    });
  }

  document.getElementById('btn-copy-clash')?.addEventListener('click', () => {
    const text = document.getElementById('config-clash-yaml')?.textContent;
    copyToClipboard(text, 'Clash YAML copied!');
  });

  document.getElementById('btn-copy-sshuttle-22')?.addEventListener('click', () => {
    const text = currentConfig?.sshuttle?.cmd_22 || document.getElementById('config-sshuttle-cmd-22')?.textContent;
    copyToClipboard(text, 'sshuttle (port 22) command copied!');
  });

  document.getElementById('btn-copy-sshuttle-2222')?.addEventListener('click', () => {
    const text = currentConfig?.sshuttle?.cmd_2222 || document.getElementById('config-sshuttle-cmd-2222')?.textContent;
    copyToClipboard(text, 'sshuttle (port 2222) command copied!');
  });

  document.getElementById('btn-copy-smtp-cmd')?.addEventListener('click', () => {
    const text = currentConfig?.smtp_tunnel?.run_cmd || document.getElementById('config-smtp-cmd')?.textContent;
    copyToClipboard(text, 'SMTP Tunnel run command copied!');
  });

  document.getElementById('btn-copy-smtp-yaml')?.addEventListener('click', () => {
    const text = currentConfig?.smtp_tunnel?.client_yaml || document.getElementById('config-smtp-yaml')?.textContent;
    copyToClipboard(text, 'SMTP Tunnel YAML copied!');
  });

  document.getElementById('btn-copy-json')?.addEventListener('click', () => {
    const text = document.getElementById('config-client-json')?.textContent;
    copyToClipboard(text, 'Mieru client JSON copied!');
  });

  document.getElementById('btn-download-json')?.addEventListener('click', () => {
    if (!currentConfig) return;
    const blob = new Blob([currentConfig.client_json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'smartiway-mieru.json';
    a.click();
    URL.revokeObjectURL(url);
    showToast('Downloaded Mieru JSON config!', 'success');
  });

  // Edit Password & Notes Modal
  document.getElementById('btn-gen-edit-pwd')?.addEventListener('click', () => {
    const pwdInput = document.getElementById('edit-new-password');
    if (pwdInput) pwdInput.value = generatePassword(12);
  });

  // Password Visibility Toggle for Add, Edit, and Settings dialogs
  document.querySelectorAll('.btn-toggle-pwd').forEach(btn => {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-target');
      const input = document.getElementById(targetId);
      if (!input) return;
      if (input.type === 'password') {
        input.type = 'text';
        btn.textContent = '🙈';
        btn.setAttribute('aria-label', 'Hide password');
      } else {
        input.type = 'password';
        btn.textContent = '👁️';
        btn.setAttribute('aria-label', 'Show password');
      }
    });
  });

  document.getElementById('form-edit-pwd')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const password = document.getElementById('edit-new-password').value;
    const notes = document.getElementById('edit-user-notes')?.value.trim() || '';
    if (!activeEditPwdUsername) return;

    if (password && password.length < 10) {
      showToast('Password must be at least 10 characters long', 'error');
      return;
    }

    const submitBtn = document.getElementById('btn-submit-edit-pwd');
    submitBtn.disabled = true;

    try {
      const res = await apiCall(userEndpoint(activeEditPwdUsername, '/password'), 'POST', { password, notes });
      showToast(res.message, 'success');
      closeModal('modal-edit-pwd');
      await refreshDashboard();
    } catch (err) {
      showToast(err.message, 'error');
      if (err.status === 503) {
        closeModal('modal-edit-pwd');
        await loadUsers();
      }
    } finally {
      submitBtn.disabled = false;
    }
  });

  // Delete User Modal
  document.getElementById('btn-confirm-delete')?.addEventListener('click', async () => {
    if (!activeDeleteUsername) return;
    const btn = document.getElementById('btn-confirm-delete');
    btn.disabled = true;

    try {
      const res = await apiCall(userEndpoint(activeDeleteUsername), 'DELETE');
      showToast(res.message, 'success');
      closeModal('modal-delete');
      await refreshDashboard();
    } catch (err) {
      showToast(err.message, 'error');
      if (err.status === 503) {
        closeModal('modal-delete');
        await loadUsers();
      }
    } finally {
      btn.disabled = false;
    }
  });

  // Hot Reload Confirmation Modal
  document.getElementById('btn-confirm-reload')?.addEventListener('click', async () => {
    closeModal('modal-reload');
    await reloadServices();
  });

  document.getElementById('btn-refresh-logs')?.addEventListener('click', loadLogs);

  document.getElementById('btn-copy-token')?.addEventListener('click', () => {
    const tokenInput = document.getElementById('settings-api-token');
    if (tokenInput && tokenInput.value) {
      copyToClipboard(tokenInput.value, 'API Token copied to clipboard!');
    }
  });

  document.getElementById('btn-regenerate-token')?.addEventListener('click', async () => {
    if (!confirm('Regenerate the 3X-UI API token? Active bots using the previous token will need the new token.')) {
      return;
    }
    const btn = document.getElementById('btn-regenerate-token');
    btn.disabled = true;
    try {
      const res = await apiCall('/api/token/regenerate', 'POST');
      const tokenInput = document.getElementById('settings-api-token');
      if (tokenInput && res.api_token) {
        tokenInput.value = res.api_token;
      }
      showToast('API Token renewed successfully!', 'success');
    } catch (err) {
      showToast('Failed to regenerate token: ' + err.message, 'error');
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById('form-settings')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const admin_username = document.getElementById('settings-admin-username').value.trim();
    const admin_password = document.getElementById('settings-admin-password').value;
    const server_host_override = document.getElementById('settings-server-override').value.trim();
    const panel_path = document.getElementById('settings-panel-path')?.value.trim() || '/portal';

    if (admin_password && admin_password.length < 10) {
      showToast('Admin password must be at least 10 characters long', 'error');
      return;
    }

    const submitBtn = document.getElementById('btn-submit-settings');
    submitBtn.disabled = true;

    try {
      const res = await apiCall('/api/settings', 'POST', {
        admin_username,
        admin_password,
        current_password: document.getElementById('settings-current-password').value,
        server_host_override,
        panel_path
      });
      showToast(res.message, 'success');
      closeModal('modal-settings');
      if (res.sign_in_again) {
        csrfToken = '';
        window.location.assign('/');
        return;
      }
      await refreshDashboard();
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      submitBtn.disabled = false;
    }
  });

  // Login Form
  document.getElementById('form-login')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    e.stopPropagation();
    const userEl = document.getElementById('login-username');
    const passEl = document.getElementById('login-password');
    const username = userEl ? userEl.value.trim() : '';
    const password = passEl ? passEl.value : '';
    if (passEl) passEl.value = '';
    const errBox = document.getElementById('login-error');
    const errText = document.getElementById('login-error-text');

    errBox.classList.add('hidden');
    const btn = document.getElementById('login-btn');
    btn.disabled = true;
    btn.innerHTML = '<span class="animate-spin">⏳</span> Authenticating...';

    try {
      const result = await apiCall('/api/auth/login', 'POST', { username, password });
      window.location.replace(result.panel_path);
    } catch (err) {
      errText.textContent = err.message || 'Login failed';
      errBox.classList.remove('hidden');
    } finally {
      btn.disabled = false;
      btn.innerHTML = '<span>Sign In</span>';
    }
  });

  // Auto refresh status every 15 seconds
  setInterval(() => {
    if (!document.getElementById('dashboard-view')?.classList.contains('hidden')) {
      loadStatus();
    }
  }, 15000);
});
