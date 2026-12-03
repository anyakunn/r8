// ============================================================
// FRONTEND (app.js) — MAIN + Admin Integration
// Bridge: fetch() → api/v1/index.php  (Bearer token auth)
// Every user and admin call goes through the backend API.
// ============================================================
const $  = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

// ---- boot config from <script id="wallet-boot-config"> ----
const BOOT = (() => {
  try {
    return JSON.parse($("#wallet-boot-config")?.textContent || "{}");
  } catch { return {}; }
})();

const API_BASE    = BOOT.apiBase || "api/v1/index.php";
const SESSION_KEY = BOOT.sessionKey || "wallet_session";

const session = { userId: null, role: null, token: null };

function loadSession() {
  try {
    const p = JSON.parse(localStorage.getItem(SESSION_KEY) || "null");
    if (p) {
      session.userId = p.userId || null;
      session.role   = p.role || null;
      session.token  = p.token || null;
    }
  } catch {}
}
function saveSession(p) {
  session.userId = p.userId ?? session.userId;
  session.role   = p.role ?? null;
  session.token  = p.token ?? session.token;
  localStorage.setItem(SESSION_KEY, JSON.stringify({
    userId: session.userId, role: session.role, token: session.token,
  }));
}
function clearSession() {
  session.userId = null; session.role = null; session.token = null;
  localStorage.removeItem(SESSION_KEY);
}
function isLoggedIn() { return Boolean(session.userId && session.token); }
function isAdmin()    { return session.role === "admin"; }

// ---- one-time hydrate from server (validates stored Bearer token) ----
async function bootInfo() {
  const headers = { "Content-Type": "application/json" };
  if (session.token) headers["Authorization"] = "Bearer " + session.token;

  const res = await fetch(API_BASE, {
    method: "POST",
    headers,
    body: JSON.stringify({ action: "bootInfo" }),
    credentials: "same-origin",
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Boot failed (${res.status})`);

  if (data.loggedIn && data.user) {
    session.userId = data.user.id;
    session.role   = data.user.role || "user";
    localStorage.setItem(SESSION_KEY, JSON.stringify({
      userId: session.userId, role: session.role, token: session.token,
    }));
  } else {
    clearSession();
  }
  return data;
}

// ---- API bridge (all traffic → api/v1/index.php) ----
const backendApi = {
  async _call(action, payload = {}) {
    const headers = { "Content-Type": "application/json" };
    if (session.token) headers["Authorization"] = "Bearer " + session.token;

    const res = await fetch(API_BASE, {
      method: "POST",
      headers,
      body: JSON.stringify({ action, ...payload }),
      credentials: "same-origin",
    });
    let data = {};
    try { data = await res.json(); } catch {}
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  },

  // auth / user profile
  register:          (d) => backendApi._call("register", d),
  login:             (d) => backendApi._call("login", d),
  logout:            ()  => backendApi._call("logout"),
  getMe:             ()  => backendApi._call("getMe"),
  updateProfile:     (d) => backendApi._call("updateProfile", d),
  changeName:        (name)        => backendApi._call("changeName", { name }),
  changeEmail:       (email)       => backendApi._call("changeEmail", { email }),
  changeBank:        (bankName, bankAccountNumber) =>
                            backendApi._call("changeBank", { bankName, bankAccountNumber }),
  getBank:           ()  => backendApi._call("getBank"),

  // wallet / transactions
  getWallet:         ()  => backendApi._call("getWallet"),
  getTransactions:   (o) => backendApi._call("getTransactions", o || {}),
  createTransaction: (d) => backendApi._call("createTransaction", d),

  // preferences + platform config + live feed
  getPanelPrefs:     ()  => backendApi._call("getPanelPrefs"),
  setPanelPrefs:     (p) => backendApi._call("setPanelPrefs", p),
  getPlatformConfig: ()  => backendApi._call("getPlatformConfig"),
  liveStat:          ()  => backendApi._call("liveStat"),

  // admin (every call requires an admin Bearer token on the backend)
  adminGetAllUsers:          ()    => backendApi._call("adminGetAllUsers"),
  adminGetAllTransactions:   ()    => backendApi._call("adminGetAllTransactions"),
  adminCredit:               (u,a,n) => backendApi._call("adminCredit",  { userId:u, amount:a, note:n }),
  adminDebit:                (u,a,n) => backendApi._call("adminDebit",   { userId:u, amount:a, note:n }),
  adminSetUserStatus:        (u,s)   => backendApi._call("adminSetUserStatus", { userId:u, status:s }),
  adminSetUserProfile:       (u,p)   => backendApi._call("adminSetUserProfile", { userId:u, patch:p }),
  adminGetUserTransactions:  (u)     => backendApi._call("adminGetUserTransactions", { userId:u }),
};

const api = { ...backendApi };

// ---- UI helpers ----
function showAuthScreen() { $("#login").hidden = false; $("#appShell").hidden = true; }
function showAppShell()   { $("#login").hidden = true;  $("#appShell").hidden = false; }
function showAppPanel(name) {
  $$("#appShell > main[data-page]").forEach(el => { el.hidden = el.dataset.page !== name; });
  $$(".nav-item").forEach(el => el.classList.toggle("is-active", el.dataset.route === name));
  // Admin nav visibility
  const adminNav = $("#navAdmin");
  if (adminNav) adminNav.hidden = !isAdmin();
}
function showFormError(el, m) { if (!el) return; el.textContent = m; el.hidden = false; }
function clearFormError(el)   { if (!el) return; el.textContent = ""; el.hidden = true; }

// ---- success banner lifecycle ----
const SUCCESS_HIDE_MS = 3500;
const _successTimers = new WeakMap();

function hideSuccess(el) {
  if (!el) return;
  const t = _successTimers.get(el);
  if (t) clearTimeout(t);
  _successTimers.delete(el);
  el.hidden = true;
}
function showSuccess(el, ms = SUCCESS_HIDE_MS) {
  if (!el) return;
  const t = _successTimers.get(el);
  if (t) clearTimeout(t);
  el.hidden = false;
  _successTimers.set(el, setTimeout(() => {
    el.hidden = true;
    _successTimers.delete(el);
  }, ms));
}

const PROFILE_SUCCESS_SELECTORS = [
  "#profileSuccess", "#nameSuccess", "#emailSuccess",
  "#bankSuccess", "#mobileSuccess", "#passwordSuccess",
];
const PROFILE_ERROR_SELECTORS = [
  "#profileError", "#nameError", "#emailError",
  "#bankError", "#mobileError", "#passwordError",
];

function clearProfileMessages() {
  for (const s of PROFILE_SUCCESS_SELECTORS) hideSuccess($(s));
  for (const s of PROFILE_ERROR_SELECTORS) clearFormError($(s));
}

// ---- renderers ----
function renderBalance({ balance = 0, currency = "MYR" } = {}) {
  const el = $("#balanceDisplay");
  if (el) el.textContent = new Intl.NumberFormat("en-MY", { style: "currency", currency }).format(balance);
}
function renderSummary(user) {
  const nameEl = $("#userNameDisplay");
  if (nameEl) nameEl.textContent = user?.name?.split(" ")[0] || "there";
  const m = $("#summaryMobile"); if (m) m.textContent = user?.mobile || "—";
  const e = $("#summaryEmail");  if (e) e.textContent = user?.email  || "—";
  const b = $("#summaryBank");   if (b) b.textContent = user?.bankName ? `${user.bankName} ${user.bankAccountNumber || "----"}` : "Not set";
}
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
}
function renderTransactions(txs, listEl, emptyEl) {
  if (!listEl) return;
  listEl.innerHTML = "";
  if (!txs.length) { if (emptyEl) emptyEl.hidden = false; return; }
  if (emptyEl) emptyEl.hidden = true;
  const fmt = new Intl.NumberFormat("en-MY", { style: "currency", currency: "MYR" });
  for (const tx of txs) {
    const li = document.createElement("li");
    li.className = "tx-item";
    const isCredit = tx.type === "credit";
    const dateStr = new Date(tx.createdAt).toLocaleString("en-MY", { dateStyle: "medium", timeStyle: "short" });
    li.innerHTML = `
      <div class="tx-main">
        <span class="tx-note">${escapeHtml(tx.note || (isCredit ? "Credit" : "Debit"))}</span>
        <span class="tx-date">${dateStr}</span>
      </div>
      <span class="tx-amount ${isCredit ? "is-credit" : "is-debit"}">${isCredit ? "+" : "−"}${fmt.format(tx.amount)}</span>`;
    listEl.appendChild(li);
  }
}

function fillProfileForm(user) {
  const set = (formId, name, val) => {
    const el = $(`#${formId} [name="${name}"]`);
    if (el) el.value = val || "";
  };
  set("profileNameForm",   "name",              user?.name);
  set("profileEmailForm",  "email",             user?.email);
  set("profileBankForm",   "bankName",          user?.bankName);
  set("profileBankForm",   "bankAccountNumber", user?.bankAccountNumber);
  set("profileMobileForm", "mobile",            user?.mobile);
}

async function submitProfileSection(payload, successEl, errorEl) {
  hideSuccess(successEl);
  clearFormError(errorEl);
  try {
    const user = await api.updateProfile(payload);
    showSuccess(successEl);
    renderSummary(user);
    return true;
  } catch (err) {
    showFormError(errorEl, err.message);
    return false;
  }
}

const PANEL_LABELS = {
  "home-banner": "Welcome banner", "home-balance": "Balance card",
  "home-quick-actions": "Quick actions", "home-profile-summary": "Profile summary",
  "home-recent-transactions": "Recent transactions",
};
function renderPanelPrefToggles(prefs) {
  const host = $("#panelPrefsToggles");
  if (!host) return;
  host.innerHTML = "";
  for (const [key, label] of Object.entries(PANEL_LABELS)) {
    const row = document.createElement("label");
    row.className = "toggle-row";
    row.innerHTML = `<span>${label}</span><input type="checkbox" data-panel-key="${key}" ${prefs[key] ? "checked" : ""} />`;
    host.appendChild(row);
  }
}
function applyPanelPrefs(prefs) {
  for (const key of Object.keys(PANEL_LABELS)) {
    const el = document.getElementById(key);
    if (el) el.hidden = !prefs[key];
  }
}

// ---- tx modal ----
let activeTxType = "credit";
function openTxModal(type) {
  activeTxType = type;
  const title = $("#txModalTitle");
  if (title) title.textContent = type === "credit" ? "Add Credit" : "Add Debit";
  const form = $("#txForm");
  if (form) form.reset();
  clearFormError($("#txError"));
  const modal = $("#txModal");
  if (modal) modal.hidden = false;
  if (form) form.elements.amount?.focus();
}
function closeTxModal() { const m = $("#txModal"); if (m) m.hidden = true; }

function switchAuthTab(tab) {
  $$("[data-auth-tab]").forEach(el => {
    const active = el.dataset.authTab === tab;
    el.classList.toggle("is-active", active);
    el.setAttribute("aria-selected", String(active));
  });
  const lf = $("#loginForm");    if (lf) lf.hidden = tab !== "login";
  const rf = $("#registerForm"); if (rf) rf.hidden = tab !== "register";
  clearFormError($("#loginError"));
  clearFormError($("#registerError"));
}

// ---- ADMIN RENDERERS ----
const rm = (n) => "RM " + Number(n || 0).toFixed(2);
const fmtTime = (ts) => new Date(ts).toLocaleString("ms-MY");

function renderAdminSummary(users) {
  const host = $("#adminSummaryCards");
  if (!host) return;
  const totalUsers  = users.length;
  const activeUsers = users.filter(u => u.status === "active").length;
  const totalBalance = users.reduce((s, u) => s + Number(u.balance || 0), 0);
  host.innerHTML = `
    <div class="card"><span>Jumlah Pengguna</span><strong>${totalUsers}</strong></div>
    <div class="card"><span>Aktif</span><strong>${activeUsers}</strong></div>
    <div class="card"><span>Baki Keseluruhan</span><strong>${rm(totalBalance)}</strong></div>`;
}

function renderAdminUsers(users) {
  const body = $("#adminUserTableBody");
  if (!body) return;
  body.innerHTML = users.map(u => `
    <tr data-user-id="${u.id}">
      <td>${escapeHtml(u.name)}${u.role === "admin" ? ' <em>(admin)</em>' : ""}</td>
      <td>${escapeHtml(u.mobile)}</td>
      <td>${rm(u.balance)}</td>
      <td>${u.status === "active" ? "Aktif" : "Beku"}</td>
      <td class="admin-actions">
        <button data-act="credit"  data-id="${u.id}">+ Credit</button>
        <button data-act="debit"   data-id="${u.id}">- Debit</button>
        <button data-act="status"  data-id="${u.id}">${u.status === "active" ? "Bekukan" : "Aktifkan"}</button>
        <button data-act="profile" data-id="${u.id}">Profil</button>
        <button data-act="history" data-id="${u.id}">Sejarah</button>
      </td>
    </tr>`).join("");
}

function renderAdminTransactions(list) {
  const body = $("#adminTxnTableBody");
  if (!body) return;
  body.innerHTML = list.map(t => `
    <tr>
      <td>${fmtTime(t.createdAt)}</td>
      <td>${escapeHtml(t.userName)}<br><small>${escapeHtml(t.userMobile)}</small></td>
      <td>${t.type === "credit" ? "Credit" : "Debit"}</td>
      <td>${t.type === "credit" ? "+" : "-"} ${rm(t.amount)}</td>
      <td>${escapeHtml(t.note || "-")}</td>
      <td>${escapeHtml(t.byAdminName || "-")}</td>
    </tr>`).join("") || `<tr><td colspan="6">Tiada transaksi.</td></tr>`;
}

// ---- ADMIN MODALS (presentation layer; data comes from backend) ----
function openAdminModal(title, bodyHTML) {
  const backdrop = $("#adminModalBackdrop");
  const titleEl  = $("#adminModalTitle");
  const bodyEl   = $("#adminModalBody");
  if (!backdrop || !titleEl || !bodyEl) return;
  titleEl.textContent = title;
  bodyEl.innerHTML = bodyHTML;
  backdrop.hidden = false;
}
function closeAdminModal() {
  const backdrop = $("#adminModalBackdrop");
  const bodyEl   = $("#adminModalBody");
  if (backdrop) backdrop.hidden = true;
  if (bodyEl) bodyEl.innerHTML = "";
}

function promptAdminMoney(user, mode) {
  const isCredit = mode === "credit";
  openAdminModal(`${isCredit ? "Tambah Baki (Credit)" : "Kurang Baki (Debit)"} — ${user.name}`, `
    <label>Jumlah (RM)
      <input id="mAmount" type="number" step="0.01" min="0.01" placeholder="0.00">
    </label>
    <label>Nota
      <input id="mNote" type="text" placeholder="contoh: top-up rasmi / pelarasan">
    </label>
    <div class="modal-actions">
      <button type="button" id="mOk">Simpan</button>
      <button type="button" id="mCancel">Batal</button>
    </div>`);

  $("#mCancel").onclick = closeAdminModal;
  $("#mOk").onclick = async () => {
    const amount = $("#mAmount").value;
    const note   = ($("#mNote").value || "").trim();
    try {
      if (isCredit) await api.adminCredit(user.id, amount, note);
      else          await api.adminDebit(user.id, amount, note);
      closeAdminModal();
      await refreshAdminView();
    } catch (err) {
      alert(err.message);
    }
  };
}

function promptAdminProfile(user) {
  openAdminModal(`Edit Profil — ${user.name}`, `
    <label>Nama
      <input id="pName" type="text" value="${escapeHtml(user.name)}">
    </label>
    <label>Nombor Telefon
      <input id="pMobile" type="text" value="${escapeHtml(user.mobile)}">
    </label>
    <label>Email
      <input id="pEmail" type="email" value="${escapeHtml(user.email || "")}">
    </label>
    <label>Password Baru (kosongkan jika tiada perubahan)
      <input id="pPassword" type="text" placeholder="tidak diubah">
    </label>
    <div class="modal-actions">
      <button type="button" id="pOk">Simpan</button>
      <button type="button" id="pCancel">Batal</button>
    </div>`);

  $("#pCancel").onclick = closeAdminModal;
  $("#pOk").onclick = async () => {
    const patch = {
      name:     $("#pName").value,
      mobile:   $("#pMobile").value,
      email:    $("#pEmail").value,
      password: ($("#pPassword").value || "").trim(),
    };
    try {
      await api.adminSetUserProfile(user.id, patch);
      closeAdminModal();
      await refreshAdminView();
    } catch (err) {
      alert(err.message);
    }
  };
}

async function promptAdminHistory(user) {
  try {
    const list = await api.adminGetUserTransactions(user.id);
    const rows = list.map(t => `
      <tr>
        <td>${fmtTime(t.createdAt)}</td>
        <td>${t.type === "credit" ? "Credit" : "Debit"}</td>
        <td>${t.type === "credit" ? "+" : "-"} ${rm(t.amount)}</td>
        <td>${escapeHtml(t.note || "-")}</td>
        <td>${escapeHtml(t.byAdminName || "-")}</td>
      </tr>`).join("");

    openAdminModal(`Sejarah — ${user.name} (${user.mobile})`, `
      <table class="admin-table">
        <thead><tr><th>Masa</th><th>Jenis</th><th>Jumlah</th><th>Nota</th><th>Oleh</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5">Tiada transaksi.</td></tr>'}</tbody>
      </table>
      <div class="modal-actions"><button type="button" id="hClose">Tutup</button></div>`);
    $("#hClose").onclick = closeAdminModal;
  } catch (err) {
    alert(err.message);
  }
}

// ---- router ----
const KNOWN_ROUTES = ["home", "history", "profile", "settings", "admin"];
function routeFromHash() { return location.hash.replace(/^#\/?/, "").split("?")[0] || "home"; }
function isAuthError(err) { return /not authenticated|session expired|admin access required|frozen/i.test(err?.message || ""); }
function navigate(route) {
  const target = `#${route}`;
  if (location.hash === target) renderRoute().catch(console.error);
  else location.hash = target;
}

async function renderRoute() {
  const route = routeFromHash();
  if (!isLoggedIn()) { showAuthScreen(); return; }
  showAppShell();
  if (!KNOWN_ROUTES.includes(route)) { navigate("home"); return; }
  if (route === "admin" && !isAdmin()) { navigate("home"); return; }
  showAppPanel(route);
  try {
    if      (route === "home")     await refreshHomeView();
    else if (route === "history")  await refreshHistoryView();
    else if (route === "profile")  await refreshProfileView();
    else if (route === "settings") await refreshSettingsView();
    else if (route === "admin")    await refreshAdminView();
  } catch (err) {
    if (isAuthError(err)) {
      clearSession(); showAuthScreen();
      if (location.hash !== "#login") location.hash = "#login";
    } else console.error(err);
  }
}

async function refreshHomeView() {
  const [user, wallet, txs, prefs] = await Promise.all([
    api.getMe(), api.getWallet(), api.getTransactions({ limit: 5 }), api.getPanelPrefs(),
  ]);
  if (user.role) session.role = user.role;
  renderSummary(user);
  renderBalance(wallet);
  renderTransactions(txs, $("#txList"), $("#txEmptyState"));
  applyPanelPrefs(prefs);
}
async function refreshHistoryView() {
  const txs = await api.getTransactions();
  renderTransactions(txs, $("#fullTxList"), $("#fullTxEmptyState"));
}
async function refreshProfileView() {
  const user = await api.getMe();
  fillProfileForm(user);
  clearProfileMessages();
}
async function refreshSettingsView() {
  const prefs = await api.getPanelPrefs();
  renderPanelPrefToggles(prefs);
}

async function refreshAdminView() {
  if (!isAdmin()) return;
  const [users, txs] = await Promise.all([
    api.adminGetAllUsers(),
    api.adminGetAllTransactions(),
  ]);
  renderAdminSummary(users);
  renderAdminUsers(users);
  renderAdminTransactions(txs);
}

// ---- profile form binder ----
function bindProfileSection(formSel, buildPayload, successSel, errorSel) {
  const form = $(formSel);
  if (!form) return;
  const btn       = form.querySelector('button[type="submit"], input[type="submit"]');
  const successEl = $(successSel);
  const errorEl   = $(errorSel);

  form.addEventListener("input", () => {
    hideSuccess(successEl);
    clearFormError(errorEl);
  });

  form.addEventListener("submit", async e => {
    e.preventDefault();
    if (btn?.disabled) return;
    if (btn) btn.disabled = true;
    try {
      const fd = new FormData(form);
      await submitProfileSection(buildPayload(fd), successEl, errorEl);
    } finally {
      if (btn) btn.disabled = false;
    }
  });
}

const str = v => String(v ?? "").trim();

// ---- events ----
function bindEvents() {
  $$("[data-auth-tab]").forEach(btn => btn.addEventListener("click", () => switchAuthTab(btn.dataset.authTab)));

  $("#loginForm")?.addEventListener("submit", async e => {
    e.preventDefault();
    clearFormError($("#loginError"));
    const fd = new FormData(e.target);
    try {
      const res = await api.login({ identity: fd.get("identity"), password: fd.get("password") });
      saveSession({ token: res.token, userId: res.userId, role: res.user?.role || "user" });
      navigate(res.user?.role === "admin" ? "admin" : "home");
    } catch (err) { showFormError($("#loginError"), err.message); }
  });

  $("#registerForm")?.addEventListener("submit", async e => {
    e.preventDefault();
    clearFormError($("#registerError"));
    const fd = new FormData(e.target);
    try {
      const res = await api.register({
        name: fd.get("name"), mobile: fd.get("mobile"),
        email: fd.get("email"), password: fd.get("password"),
      });
      saveSession({ token: res.token, userId: res.userId, role: res.user?.role || "user" });
      navigate("home");
    } catch (err) { showFormError($("#registerError"), err.message); }
  });

  // tx modal
  $("#btnOpenCredit")?.addEventListener("click", () => openTxModal("credit"));
  $("#btnOpenDebit")?.addEventListener("click",  () => openTxModal("debit"));
  $("#btnCloseTxModal")?.addEventListener("click", closeTxModal);

  $("#txForm")?.addEventListener("submit", async e => {
    e.preventDefault();
    clearFormError($("#txError"));
    const fd = new FormData(e.target);
    try {
      await api.createTransaction({ type: activeTxType, amount: fd.get("amount"), note: fd.get("note") });
      closeTxModal();
      if (routeFromHash() === "home")    await refreshHomeView();
      if (routeFromHash() === "history") await refreshHistoryView();
    } catch (err) { showFormError($("#txError"), err.message); }
  });

  // Profile tab
  bindProfileSection(
    "#profileNameForm",
    fd => ({ name: str(fd.get("name")) }),
    "#nameSuccess", "#nameError",
  );
  bindProfileSection(
    "#profileEmailForm",
    fd => ({ email: str(fd.get("email")) }),
    "#emailSuccess", "#emailError",
  );
  bindProfileSection(
    "#profileBankForm",
    fd => ({
      bankName: str(fd.get("bankName")),
      bankAccountNumber: str(fd.get("bankAccountNumber")),
    }),
    "#bankSuccess", "#bankError",
  );
  bindProfileSection(
    "#profileMobileForm",
    fd => ({ mobile: str(fd.get("mobile")) }),
    "#mobileSuccess", "#mobileError",
  );

  (() => {
    const form = $("#profilePasswordForm");
    if (!form) return;
    const btn       = form.querySelector('button[type="submit"], input[type="submit"]');
    const successEl = $("#passwordSuccess");
    const errorEl   = $("#passwordError");

    form.addEventListener("input", () => {
      hideSuccess(successEl);
      clearFormError(errorEl);
    });

    form.addEventListener("submit", async e => {
      e.preventDefault();
      if (btn?.disabled) return;

      const fd      = new FormData(form);
      const current = String(fd.get("password")        ?? "");
      const next    = String(fd.get("newPassword")     ?? "");
      const confirm = String(fd.get("confirmPassword") ?? "");

      if (next !== confirm) {
        hideSuccess(successEl);
        showFormError(errorEl, "New passwords do not match");
        return;
      }

      if (btn) btn.disabled = true;
      try {
        const ok = await submitProfileSection(
          { password: current, newPassword: next },
          successEl, errorEl,
        );
        if (ok) form.reset();
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  })();

  // settings — panel preferences only (server persisted)
  $("#panelPrefsToggles")?.addEventListener("change", async e => {
    const input = e.target;
    if (!input.matches("input[data-panel-key]")) return;
    try {
      const prefs = await api.getPanelPrefs();
      prefs[input.dataset.panelKey] = input.checked;
      await api.setPanelPrefs(prefs);
      if (routeFromHash() === "home") applyPanelPrefs(prefs);
    } catch (err) {
      if (isAuthError(err)) { clearSession(); showAuthScreen(); navigate("login"); }
      else console.error(err);
    }
  });

  $("#btnLogout")?.addEventListener("click", async () => {
    try { await api.logout(); } catch {}
    clearSession();
    navigate("login");
  });

  // modal dismissal
  $("#txModal")?.addEventListener("click", e => { if (e.target === $("#txModal")) closeTxModal(); });
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") {
      if ($("#txModal") && !$("#txModal").hidden) closeTxModal();
      if ($("#adminModalBackdrop") && !$("#adminModalBackdrop").hidden) closeAdminModal();
    }
  });

  // ---- ADMIN events (all actions resolved through backend endpoints) ----
  $("#adminUserTableBody")?.addEventListener("click", async e => {
    const btn = e.target.closest("button[data-act]");
    if (!btn) return;
    const act = btn.dataset.act;
    const id  = btn.dataset.id;
    try {
      const users = await api.adminGetAllUsers();
      const user  = users.find(u => u.id === id);
      if (!user) return;

      if (act === "credit")  promptAdminMoney(user, "credit");
      if (act === "debit")   promptAdminMoney(user, "debit");
      if (act === "profile") promptAdminProfile(user);
      if (act === "history") promptAdminHistory(user);

      if (act === "status") {
        const next = user.status === "active" ? "frozen" : "active";
        if (!confirm(`Tukar status ${user.name} kepada "${next}"?`)) return;
        await api.adminSetUserStatus(user.id, next);
        await refreshAdminView();
      }
    } catch (err) {
      alert(err.message);
      if (isAuthError(err)) { clearSession(); showAuthScreen(); navigate("login"); }
    }
  });

  $("#adminModalBackdrop")?.addEventListener("click", e => {
    if (e.target === $("#adminModalBackdrop")) closeAdminModal();
  });
}

async function boot() {
  loadSession();
  bindEvents();
  try { await bootInfo(); }
  catch (e) { console.warn("boot:", e.message); }
  window.addEventListener("hashchange", () => renderRoute().catch(console.error));
  renderRoute().catch(console.error);
}
boot();
