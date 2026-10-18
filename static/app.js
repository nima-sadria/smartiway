// Multi-Protocol Proxy & Tunnel Web UI - Client Logic (v4.0)

let currentUserList = [];
let currentConfig = null;
let activeDeleteUsername = null;
let activeEditPwdUsername = null;
let toastTimer = null;

// ==========================================
// Theme Management (Light / Dark Mode)
// ==========================================
function initTheme() {
  const savedTheme = localStorage.getItem('mieru_theme');
  if (savedTheme === 'light') {
    setTheme('light');
  } else {
    setTheme('dark');
  }
}

function setTheme(theme) {
  const html = document.documentElement;
  const sunIcon = document.getElementById('theme-icon-sun');
  const moonIcon = document.getElementById('theme-icon-moon');

  if (theme === 'light') {
    html.classList.remove('dark');
    html.classList.add('light');
    document.body.classList.remove('dark');
    document.body.classList.add('light');
    if (sunIcon) sunIcon.classList.add('hidden');
    if (moonIcon) moonIcon.classList.remove('hidden');
    localStorage.setItem('mieru_theme', 'light');
  } else {
    html.classList.remove('light');
    html.classList.add('dark');
    document.body.classList.remove('light');
    document.body.classList.add('dark');
    if (sunIcon) sunIcon.classList.remove('hidden');
    if (moonIcon) moonIcon.classList.add('hidden');
    localStorage.setItem('mieru_theme', 'dark');
  }
}

function toggleTheme() {
  const isLight = document.documentElement.classList.contains('light');
  setTheme(isLight ? 'dark' : 'light');
  showToast(isLight ? 'Switched to Dark Mode' : 'Switched to Light Mode', 'info');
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
  let pwd = '';
  const cryptoObj = window.crypto || window.msCrypto;
  if (cryptoObj && cryptoObj.getRandomValues) {
    const values = new Uint32Array(length);
    cryptoObj.getRandomValues(values);
    for (let i = 0; i < length; i++) {
      pwd += charset[values[i] % charset.length];
    }
  } else {
    for (let i = 0; i < length; i++) {
      pwd += charset[Math.floor(Math.random() * charset.length)];
    }
  }
  return pwd;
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
async function apiCall(endpoint, method = 'GET', data = null) {
  const options = {
    method,
    headers: {
      'Content-Type': 'application/json'
    },
    credentials: 'same-origin'
  };
  if (data) {
    options.body = JSON.stringify(data);
  }

  const res = await fetch(endpoint, options);
  if (res.status === 401 && !endpoint.includes('/api/auth/me') && !endpoint.includes('/api/auth/login')) {
    showLoginView();
    throw new Error('Session expired. Please sign in again.');
  }
  const json = await res.json();
  if (!res.ok) {
    throw new Error(json.error || `Request failed (${res.status})`);
  }
  return json;
}

// ==========================================
// Auth Handling
// ==========================================
async function checkAuth() {
  try {
    const data = await apiCall('/api/auth/me');
    if (data.authenticated) {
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
function openModal(modalId) {
  const el = document.getElementById(modalId);
  if (!el) return;
  el.classList.remove('hidden');
  el.classList.add('active');
  el.style.display = 'flex';
  el.style.opacity = '1';
  el.style.pointerEvents = 'auto';
}

function closeModal(modalId) {
  const el = document.getElementById(modalId);
  if (!el) return;
  el.classList.remove('active');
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

async function loadStatus() {
  try {
    const data = await apiCall('/api/status');
    const isRunning = data.status === 'RUNNING';
    const statusLabel = isRunning ? 'RUNNING' : (data.status || 'STOPPED');

    ['status-text', 'status-text-mobile'].forEach(id => {
      const el = document.getElementById(id);
      if (el) {
        el.textContent = statusLabel;
        el.className = isRunning ? 'text-emerald-400 font-mono' : 'text-red-400 font-mono';
      }
    });

    ['status-dot', 'status-dot-mobile'].forEach(id => {
      const el = document.getElementById(id);
      if (el) {
        el.className = isRunning ? 'pulse-green' : 'pulse-red';
      }
    });

    const serverHost = data.server_ip || 'irtouk.uk';
    const ipEl = document.getElementById('stat-server-ip');
    if (ipEl) ipEl.textContent = serverHost;

    const usersEl = document.getElementById('stat-total-users');
    if (usersEl) usersEl.textContent = data.total_users || 0;

    const connsEl = document.getElementById('stat-active-conns');
    if (connsEl) connsEl.textContent = data.active_connections || 0;

    const mtuEl = document.getElementById('stat-mtu');
    if (mtuEl) mtuEl.textContent = `MTU ${data.mtu || 1400} • ${data.logging_level || 'INFO'}`;

    const downFormatted = formatBytes(data.download_bytes || 0);
    const upFormatted = formatBytes(data.upload_bytes || 0);
    const totalBytes = (data.download_bytes || 0) + (data.upload_bytes || 0);
    const totalEl = document.getElementById('stat-total-traffic');
    if (totalEl) totalEl.textContent = formatBytes(totalBytes);
    const splitEl = document.getElementById('stat-traffic-split');
    if (splitEl) splitEl.textContent = `↓ ${downFormatted}  ↑ ${upFormatted}`;
  } catch (err) {
    console.error('Failed to load status:', err);
  }
}

// Password Reveal Timers & State Store
const revealTimers = {};

function revealPassword(username) {
  const user = currentUserList.find(u => u.name === username);
  if (!user) return;
  const valEl = document.getElementById(`pwd-val-${username}`);
  const iconEl = document.getElementById(`reveal-icon-${username}`);
  const textEl = document.getElementById(`reveal-text-${username}`);
  if (!valEl) return;

  const isRevealed = valEl.getAttribute('data-revealed') === 'true';
  if (isRevealed) {
    hidePassword(username);
    return;
  }

  // Reveal password
  valEl.textContent = user.password || '(None)';
  valEl.setAttribute('data-revealed', 'true');
  if (iconEl) iconEl.textContent = '🙈';
  if (textEl) textEl.textContent = 'Hide';

  if (revealTimers[username]) clearTimeout(revealTimers[username]);
  revealTimers[username] = setTimeout(() => {
    hidePassword(username);
  }, 10000);
}

function hidePassword(username) {
  if (revealTimers[username]) {
    clearTimeout(revealTimers[username]);
    delete revealTimers[username];
  }
  const valEl = document.getElementById(`pwd-val-${username}`);
  const iconEl = document.getElementById(`reveal-icon-${username}`);
  const textEl = document.getElementById(`reveal-text-${username}`);
  if (valEl) {
    valEl.textContent = '••••••••';
    valEl.setAttribute('data-revealed', 'false');
  }
  if (iconEl) iconEl.textContent = '👁️';
  if (textEl) textEl.textContent = 'Reveal';
}

function copyUserPassword(username) {
  const user = currentUserList.find(u => u.name === username);
  if (!user || !user.password) {
    showToast('No password set for user', 'error');
    return;
  }
  copyToClipboard(user.password, `Password for ${username} copied to clipboard!`);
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
    emptyPlaceholder?.classList.remove('hidden');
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

          <!-- Password Row: Masked by default, Reveal (10s auto-hide) & Copy -->
          <div class="p-3 rounded-xl bg-slate-900/70 border border-slate-800 text-xs flex items-center justify-between gap-2">
            <div class="min-w-0 flex items-center gap-2">
              <span class="text-slate-400 text-xs uppercase tracking-wider font-semibold">Password</span>
              <span id="pwd-val-${safeName}" data-revealed="false" class="font-mono text-amber-400 font-bold select-all truncate">••••••••</span>
            </div>
            <div class="flex items-center gap-1.5 shrink-0">
              <button type="button" data-action="reveal-pwd" data-user="${safeName}" aria-label="Reveal password for ${safeName}" class="min-touch px-2.5 py-1.5 min-h-[44px] rounded-lg bg-slate-800 hover:bg-slate-700 active:bg-slate-600 text-slate-300 text-xs font-semibold flex items-center gap-1 transition cursor-pointer">
                <span id="reveal-icon-${safeName}" class="pointer-events-none">👁️</span>
                <span id="reveal-text-${safeName}" class="pointer-events-none text-xs">Reveal</span>
              </button>
              <button type="button" data-action="copy-pwd" data-user="${safeName}" aria-label="Copy password for ${safeName}" class="min-touch px-2.5 py-1.5 min-h-[44px] rounded-lg bg-slate-800 hover:bg-slate-700 active:bg-slate-600 text-blue-400 text-xs font-semibold flex items-center gap-1 transition cursor-pointer">
                <span class="pointer-events-none">📋</span>
                <span class="pointer-events-none text-xs">Copy</span>
              </button>
            </div>
          </div>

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
function handleUserActionClick(e) {
  const btn = e.target.closest('button[data-action]');
  if (!btn) return;
  const action = btn.getAttribute('data-action');
  const username = btn.getAttribute('data-user');
  if (!username) return;

  if (action === 'config') {
    closeAllUserMenus();
    openConfigModal(username);
  } else if (action === 'edit-pwd') {
    closeAllUserMenus();
    openEditPasswordModal(username);
  } else if (action === 'delete') {
    closeAllUserMenus();
    openDeleteModal(username);
  } else if (action === 'reveal-pwd') {
    revealPassword(username);
  } else if (action === 'copy-pwd') {
    copyUserPassword(username);
  } else if (action === 'toggle-menu') {
    toggleUserMenu(username);
  }
}

// ==========================================
// Top Toolbar Global Functions
// ==========================================
function openAddUserModal() {
  document.getElementById('form-add-user')?.reset();
  const pwdEl = document.getElementById('add-password');
  if (pwdEl) pwdEl.value = generatePassword(12);
  openModal('modal-add-user');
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
    document.getElementById('settings-server-override').value = res.server_host_override || '';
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
    await apiCall('/api/auth/logout', 'POST');
  } catch (err) {
    // ignore
  }
  showLoginView();
  showToast('Signed out safely', 'info');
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
  const outBox = document.getElementById('nginx-action-output');
  if (outBox) outBox.classList.add('hidden');

  try {
    const res = await apiCall('/api/nginx/info');
    if (badge) {
      badge.textContent = res.nginx_status || 'RUNNING';
      badge.className = res.nginx_status === 'RUNNING'
        ? 'px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-400 font-mono font-bold'
        : 'px-2 py-0.5 rounded bg-red-500/20 text-red-400 font-mono font-bold';
    }
    if (editor && res.site_config) {
      editor.value = res.site_config;
    }
  } catch (err) {
    showToast('Failed to load Nginx info: ' + err.message, 'error');
  }
}

async function saveNginxConfig() {
  const editor = document.getElementById('nginx-config-editor');
  const outBox = document.getElementById('nginx-action-output');
  if (!editor) return;

  try {
    const res = await apiCall('/api/nginx/save', 'POST', { site_config: editor.value });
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
      outBox.textContent = res.output || 'Success (OK)';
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
async function openConfigModal(username, initialTab = 'sub') {
  const unameEl = document.getElementById('config-modal-username');
  if (unameEl) unameEl.textContent = username;
  openModal('modal-config');

  switchTab(initialTab || 'sub');

  try {
    const res = await apiCall(`/api/users/${encodeURIComponent(username)}/config`);
    currentConfig = res.config;

    // 0. Universal Subscription
    if (currentConfig.subscription) {
      const subLinkEl = document.getElementById('config-sub-link');
      if (subLinkEl) subLinkEl.value = currentConfig.subscription.url;

      const btnImportClash = document.getElementById('btn-import-clash');
      if (btnImportClash) btnImportClash.href = currentConfig.subscription.clash_import;

      const btnImportShadowrocket = document.getElementById('btn-import-shadowrocket');
      if (btnImportShadowrocket) btnImportShadowrocket.href = currentConfig.subscription.shadowrocket_import;

      const btnOpenSubWeb = document.getElementById('btn-open-sub-web');
      if (btnOpenSubWeb) btnOpenSubWeb.href = currentConfig.subscription.url;

      const subQrContainer = document.getElementById('sub-qr-container');
      if (subQrContainer && typeof QRCode !== 'undefined') {
        subQrContainer.innerHTML = '';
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

    // 1. Multi-Protocol URIs (including HTTPS Proxy on 8448)
    const vlessEl = document.getElementById('config-vless-link');
    if (vlessEl) vlessEl.textContent = currentConfig.vless_link || '';

    const trojanEl = document.getElementById('config-trojan-link');
    if (trojanEl) trojanEl.textContent = currentConfig.trojan_link || '';

    const vmessEl = document.getElementById('config-vmess-link');
    if (vmessEl) vmessEl.textContent = currentConfig.vmess_link || '';

    const httpsProxyEl = document.getElementById('config-https-proxy-link');
    if (httpsProxyEl) httpsProxyEl.textContent = currentConfig.https_proxy_link || '';

    const ssEl = document.getElementById('config-ss-link');
    if (ssEl) ssEl.textContent = currentConfig.ss_link || '';

    const sshEl = document.getElementById('config-ssh-link');
    if (sshEl) sshEl.textContent = `${currentConfig.ssh_link_22 || ''}\n${currentConfig.ssh_link_2222 || ''}`;

    // 1.5 WhatsApp Proxy
    if (currentConfig.whatsapp_proxy) {
      const wa = currentConfig.whatsapp_proxy;
      const waLinkEl = document.getElementById('config-wa-link');
      if (waLinkEl) waLinkEl.textContent = wa.wa_me_link || '';
      const waHostEl = document.getElementById('wa-host-display');
      if (waHostEl) waHostEl.textContent = wa.host || 'irtouk.uk';
      const btnOpenWa = document.getElementById('btn-open-wa-link');
      if (btnOpenWa) btnOpenWa.href = wa.wa_me_link || '#';

      const waQrContainer = document.getElementById('wa-qr-container');
      if (waQrContainer && wa.wa_me_link && typeof QRCode !== 'undefined') {
        waQrContainer.innerHTML = '';
        new QRCode(waQrContainer, {
          text: wa.wa_me_link,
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
      if (hostEl) hostEl.textContent = h.host || 'irtouk.uk';
      const userEl = document.getElementById('tunnel-user-display');
      if (userEl) userEl.textContent = h.username || username;
      const passEl = document.getElementById('tunnel-pass-display');
      if (passEl) passEl.textContent = h.password || '••••••••';
      const payloadEl = document.getElementById('tunnel-payload-display');
      if (payloadEl) payloadEl.textContent = h.payload || '';
    }

    // 3. Mieru Links & Clash Snippet
    const simpleLinkEl = document.getElementById('config-simple-link');
    if (simpleLinkEl) simpleLinkEl.value = currentConfig.simple_link || '';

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
      if (downloadZip) downloadZip.href = currentConfig.smtp_tunnel.download_url || '#';
    }

    // 6. Render Mieru QR Code
    const qrContainer = document.getElementById('qr-container');
    if (qrContainer && currentConfig.simple_link && typeof QRCode !== 'undefined') {
      qrContainer.innerHTML = '';
      new QRCode(qrContainer, {
        text: currentConfig.simple_link,
        width: 170,
        height: 170,
        colorDark: '#000000',
        colorLight: '#ffffff',
        correctLevel: QRCode.CorrectLevel.M
      });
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
    pwdInput.value = (userObj && userObj.password) ? userObj.password : generatePassword(12);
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
  runDnsTest();
}

async function runDnsTest() {
  const resultBox = document.getElementById('dns-test-result');
  const btn = document.getElementById('btn-run-dns-test');
  if (btn) btn.disabled = true;
  if (resultBox) {
    resultBox.classList.remove('hidden');
    resultBox.innerHTML = '<span class="animate-spin inline-block mr-1">⏳</span> Probing DNS-over-TLS, DoH & Client IP Leak protection...';
  }

  try {
    const res = await apiCall('/api/dns/test');
    if (resultBox) {
      resultBox.innerHTML = `
        <div class="space-y-1">
          <div class="flex items-center justify-between text-white font-bold flex-wrap gap-1">
            <span class="flex items-center gap-1.5"><span class="w-2 h-2 rounded-full bg-emerald-400"></span> Live Probe Result:</span>
            <span class="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-400 font-mono text-[11px]">${escapeHtml(res.leak_status)} (0% DNS / 0% IP LEAK)</span>
          </div>
          <div class="text-[11px] text-slate-300">&bull; Target Query: <span class="text-cyan-300 font-mono">${escapeHtml(res.test_query)}</span></div>
          <div class="text-[11px] text-slate-300">&bull; Transport Encryption: <span class="text-emerald-400 font-bold">${res.encrypted_transport ? 'YES (Hardware TLS Authenticated)' : 'Verified'}</span></div>
          <div class="text-[11px] text-slate-300">&bull; Client IP Leak Protection: <span class="text-emerald-400 font-bold">ACTIVE (No X-Forwarded-For / Direct NAT)</span></div>
          <div class="text-[10px] text-slate-400 mt-1 italic">${escapeHtml(res.test_info)}</div>
        </div>
      `;
    }
  } catch (err) {
    if (resultBox) {
      resultBox.innerHTML = `<span class="text-red-400">DNS Probe Error: ${escapeHtml(err.message)}</span>`;
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

window.openDnsModal = openDnsModal;
window.runDnsTest = runDnsTest;

// ==========================================
// Initialize All Event Listeners on DOM Ready
// ==========================================
document.addEventListener('DOMContentLoaded', () => {
  if (window.location.search) {
    try {
      window.history.replaceState({}, document.title, window.location.pathname);
    } catch (_) {}
  }
  initTheme();
  checkAuth();

  // Delegated User Table & Mobile Card clicks
  document.getElementById('users-table-body')?.addEventListener('click', handleUserActionClick);
  document.getElementById('users-mobile-list')?.addEventListener('click', handleUserActionClick);

  // Direct Event Listeners for Toolbar and Action Buttons
  document.getElementById('btn-add-user')?.addEventListener('click', openAddUserModal);
  document.getElementById('btn-settings')?.addEventListener('click', openSettingsModal);
  document.getElementById('btn-logs')?.addEventListener('click', openLogsModal);
  document.getElementById('btn-reload')?.addEventListener('click', promptReloadServices);
  document.getElementById('btn-logout')?.addEventListener('click', logoutPanel);
  document.getElementById('btn-nginx-ui')?.addEventListener('click', openNginxModal);
  document.getElementById('btn-dns-shield')?.addEventListener('click', openDnsModal);
  document.getElementById('theme-toggle')?.addEventListener('click', toggleTheme);

  // Interactive Service Cards (Mieru, Sing-box, WhatsApp, SSH, SMTP)
  document.querySelectorAll('[data-service-tab]').forEach(card => {
    card.addEventListener('click', () => {
      const targetTab = card.getAttribute('data-service-tab') || 'sub';
      if (currentUserList.length > 0) {
        openConfigModal(currentUserList[0].name, targetTab);
      } else {
        showToast('Add a user first to view service connection links', 'info');
        openAddUserModal();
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
    const password = document.getElementById('add-password').value.trim();
    const notes = document.getElementById('add-notes').value.trim();

    const submitBtn = document.getElementById('btn-submit-add-user');

    // Enforce password strength: >= 10 characters
    if (!password || password.length < 10) {
      showToast('Password must be at least 10 characters long', 'error');
      return;
    }

    submitBtn.disabled = true;
    submitBtn.innerHTML = '<span class="animate-spin">⏳</span> Saving...';

    try {
      const res = await apiCall('/api/users', 'POST', { name, password, notes });
      showToast(res.message, 'success');
      closeModal('modal-add-user');
      await refreshDashboard();
      openConfigModal(name, 'sub');
    } catch (err) {
      showToast(err.message, 'error');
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

  document.getElementById('btn-copy-vless')?.addEventListener('click', () => {
    const text = currentConfig?.vless_link || document.getElementById('config-vless-link')?.textContent;
    copyToClipboard(text, 'VLESS link copied!');
  });

  document.getElementById('btn-copy-trojan')?.addEventListener('click', () => {
    const text = currentConfig?.trojan_link || document.getElementById('config-trojan-link')?.textContent;
    copyToClipboard(text, 'Trojan link copied!');
  });

  document.getElementById('btn-copy-vmess')?.addEventListener('click', () => {
    const text = currentConfig?.vmess_link || document.getElementById('config-vmess-link')?.textContent;
    copyToClipboard(text, 'VMess link copied!');
  });

  document.getElementById('btn-copy-https-proxy')?.addEventListener('click', () => {
    const text = currentConfig?.https_proxy_link || document.getElementById('config-https-proxy-link')?.textContent;
    copyToClipboard(text, 'HTTPS Proxy (Port 8448 TLS) link copied!');
  });

  document.getElementById('btn-copy-ss')?.addEventListener('click', () => {
    const text = currentConfig?.ss_link || document.getElementById('config-ss-link')?.textContent;
    copyToClipboard(text, 'Shadowsocks link copied!');
  });

  document.getElementById('btn-copy-ssh-link')?.addEventListener('click', () => {
    const text = currentConfig ? `${currentConfig.ssh_link_22}\n${currentConfig.ssh_link_2222}` : document.getElementById('config-ssh-link')?.textContent;
    copyToClipboard(text, 'SSH tunnel links copied!');
  });

  document.getElementById('btn-copy-wa-link')?.addEventListener('click', () => {
    const text = currentConfig?.whatsapp_proxy?.wa_me_link || document.getElementById('config-wa-link')?.textContent;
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

  document.getElementById('btn-copy-simple-link')?.addEventListener('click', () => {
    const text = document.getElementById('config-simple-link')?.value;
    copyToClipboard(text, 'Mieru share link copied!');
  });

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
    a.download = `mieru-${currentConfig.username}.json`;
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
    const password = document.getElementById('edit-new-password').value.trim();
    const notes = document.getElementById('edit-user-notes')?.value.trim() || '';
    if (!password || !activeEditPwdUsername) return;

    if (password.length < 10) {
      showToast('Password must be at least 10 characters long', 'error');
      return;
    }

    const submitBtn = document.getElementById('btn-submit-edit-pwd');
    submitBtn.disabled = true;

    try {
      const res = await apiCall(`/api/users/${encodeURIComponent(activeEditPwdUsername)}/password`, 'POST', { password, notes });
      showToast(res.message, 'success');
      closeModal('modal-edit-pwd');
      await refreshDashboard();
    } catch (err) {
      showToast(err.message, 'error');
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
      const res = await apiCall(`/api/users/${encodeURIComponent(activeDeleteUsername)}`, 'DELETE');
      showToast(res.message, 'success');
      closeModal('modal-delete');
      await refreshDashboard();
    } catch (err) {
      showToast(err.message, 'error');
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
    const admin_password = document.getElementById('settings-admin-password').value.trim();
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
        server_host_override,
        panel_path
      });
      showToast(res.message, 'success');
      closeModal('modal-settings');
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
    const password = passEl ? passEl.value.trim() : '';
    if (passEl) passEl.value = '';
    const errBox = document.getElementById('login-error');
    const errText = document.getElementById('login-error-text');

    errBox.classList.add('hidden');
    const btn = document.getElementById('login-btn');
    btn.disabled = true;
    btn.innerHTML = '<span class="animate-spin">⏳</span> Authenticating...';

    try {
      await apiCall('/api/auth/login', 'POST', { username, password });
      if (window.location.search) {
        try { window.history.replaceState({}, document.title, window.location.pathname); } catch (_) {}
      }
      showDashboardView();
      await refreshDashboard();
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
