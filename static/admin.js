"use strict";
// Panel administratora CorporateChat. Dane z serwera trafiają do DOM wyłącznie przez textContent
// (ochrona przed XSS – nicki i nazwy pochodzą od użytkowników i dostawcy tożsamości).
// Uprawnienia sprawdza serwer przy każdym żądaniu; ukrywanie elementów tutaj to tylko wygoda.

const $ = id => document.getElementById(id);
let ssoConfig = null;

async function api(method, path, body) {
  const opts = {method, headers: {}, credentials: "same-origin"};
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch("/admin/api" + path, opts);
  if (res.status === 401 && path !== "/login" && path !== "/me") {
    showAuth("Sesja panelu wygasła – zaloguj się ponownie.");
  }
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const data = await res.json();
      if (typeof data.detail === "string") detail = data.detail;
      else if (Array.isArray(data.detail)) detail = data.detail.map(d => d.msg).join("; ");
    } catch (_) { /* odpowiedź bez JSON */ }
    const err = new Error(detail);
    err.status = res.status;
    throw err;
  }
  return res.status === 204 ? null : res.json();
}

const formatTime = iso => new Date(iso).toLocaleString("pl-PL", {dateStyle: "medium", timeStyle: "short"});

function cell(text) {
  const td = document.createElement("td");
  td.textContent = text;
  return td;
}

function badge(text, kind) {
  const span = document.createElement("span");
  span.className = "badge " + kind;
  span.textContent = text;
  return span;
}

function setResult(id, text, ok) {
  $(id).textContent = text;
  $(id).className = "result " + (ok ? "ok" : "fail");
}

// --- Logowanie do panelu i konto administratora ----------------------------------------------------

function showForm(which) {
  $("adminLogin").classList.toggle("hidden", which !== "login");
  $("adminSetup").classList.toggle("hidden", which !== "setup");
  $("setupPassword2").value = "";
  $("authError").textContent = "";
}

// Jednorazowe sekrety (hasło tymczasowe, klucz dla nowego administratora) nie mogą zostać w stronie po wylogowaniu
// lub wygaśnięciu sesji – kolejna osoba logująca się w tej przeglądarce zobaczyłaby je po otwarciu panelu.
function clearOneTimeSecrets() {
  for (const id of ["tempPassword", "tempPasswordUser", "tempPasswordHours", "newKey"]) $(id).textContent = "";
  $("tempPasswordBox").classList.add("hidden");
  $("newKeyBox").classList.add("hidden");
}

async function showAuth(message) {
  clearOneTimeSecrets();
  $("panel").classList.add("hidden");
  $("adminAuth").classList.remove("hidden");
  let setupRequired = false;
  try {
    const status = await api("GET", "/status");
    setupRequired = status.setup_required;
    // Reguły hasła podaje serwer – podpowiedź jest zgodna z tym, co sprawdza services.py.
    $("setupPasswordHint").textContent = status.password_rules ? `Hasło: ${status.password_rules}; inne niż nick.` : "";
  } catch (_) { /* zostaje logowanie */ }
  showForm(setupRequired ? "setup" : "login");
  $("showLogin").classList.toggle("hidden", setupRequired);
  if (setupRequired) {
    $("setupIntro").textContent = "Pierwsze uruchomienie: nie ma jeszcze administratora. Wpisz klucz instalacyjny " +
      "z konsoli serwera (wypisywany przy starcie aplikacji) i utwórz konto.";
  }
  $("authError").textContent = message || "";
}

$("showSetup").addEventListener("click", () => showForm("setup"));
$("showLogin").addEventListener("click", () => showForm("login"));

$("adminLogin").addEventListener("submit", async e => {
  e.preventDefault();
  try {
    await api("POST", "/login", {username: $("loginUsername").value.trim(), password: $("loginPassword").value});
    $("loginPassword").value = "";
    await showPanel();
  } catch (err) { $("authError").textContent = err.message; }
});

$("adminSetup").addEventListener("submit", async e => {
  e.preventDefault();
  // Hasło wpisane dwa razy chroni przed literówką. Sprawdzamy przed wysłaniem, więc przy różnych hasłach
  // jednorazowy klucz instalacyjny nie zostaje zużyty.
  if ($("setupPassword").value !== $("setupPassword2").value) {
    $("authError").textContent = "Hasła nie są takie same – wpisz je ponownie.";
    $("setupPassword2").value = "";
    $("setupPassword2").focus();
    return;
  }
  try {
    await api("POST", "/setup", {
      setup_key: $("setupKey").value.replace(/\s+/g, ""),  // klucz skopiowany z konsoli bywa z odstępami
      username: $("setupUsername").value.trim(),
      password: $("setupPassword").value,
    });
    $("setupKey").value = ""; $("setupPassword").value = ""; $("setupPassword2").value = "";
    await showPanel();
  } catch (err) { $("authError").textContent = err.message; }
});

$("adminLogout").addEventListener("click", async () => {
  try { await api("POST", "/logout"); } catch (_) { /* sesja mogła już wygasnąć */ }
  showAuth("");
});

async function showPanel() {
  const me = await api("GET", "/me");
  $("adminName").textContent = me.username;
  $("sessionMinutes").textContent = me.session_minutes;
  $("adminAuth").classList.add("hidden");
  // Formularz SSO jest zablokowany do czasu wczytania konfiguracji (odblokowuje go fillSsoForm),
  // inaczej spóźniona odpowiedź serwera nadpisałaby to, co administrator zdążył już wpisać.
  setSsoFormDisabled(true);
  $("localLogin").disabled = true;
  $("panel").classList.remove("hidden");
  await Promise.all([loadUsers(), loadSso(), loadAdmins(), loadArchive()]);
}

// --- Użytkownicy -----------------------------------------------------------------------------------

function actionButton(label, kind, onClick) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = kind;
  button.textContent = label;
  button.addEventListener("click", onClick);
  return button;
}

const STATUS_TEXT = {online: "aktywny", zalogowany: "zalogowany", offline: "nieaktywny"};

function statusCell(u) {
  const td = document.createElement("td");
  const label = document.createElement("span");
  label.className = "status " + u.status;
  label.textContent = STATUS_TEXT[u.status] || u.status;
  td.appendChild(label);
  const where = u.online_rooms.map(r => "#" + r);
  if (u.in_panel) where.push("panel administratora");
  if (where.length) {
    const places = document.createElement("span");
    places.className = "status-rooms";
    places.textContent = where.join(", ");
    td.appendChild(places);
  }
  return td;
}

async function loadUsers() {
  const users = await api("GET", "/users");
  const rows = users.map(u => {
    const tr = document.createElement("tr");
    tr.classList.toggle("blocked", u.blocked);
    const name = cell(u.username);
    if (u.is_me) name.appendChild(badge("ty", ""));
    if (u.admin) name.appendChild(badge("admin", "admin"));
    if (u.blocked) name.appendChild(badge("zablokowane", "blocked"));
    if (u.password_change_pending) name.appendChild(badge("hasło tymczasowe", "pending"));
    const method = cell("");
    method.appendChild(badge(u.method === "sso" ? "SSO" : "hasło", u.method === "sso" ? "sso" : ""));
    const actions = document.createElement("td");
    actions.className = "actions";
    if (!u.is_me) {  // własnego konta nie blokuje się ani nie resetuje z panelu
      actions.appendChild(u.blocked
        ? actionButton("Odblokuj", "secondary", () => setBlocked(u.username, false))
        : actionButton("Zablokuj", "danger", () => setBlocked(u.username, true)));
      if (u.method !== "sso") {  // hasło konta SSO zmienia się u dostawcy tożsamości
        actions.appendChild(actionButton("Hasło tymczasowe", "secondary", () => temporaryPassword(u.username)));
      }
    }
    tr.append(name, method, cell(formatTime(u.created_at)), statusCell(u), cell(String(u.sessions)), actions);
    return tr;
  });
  $("usersTable").replaceChildren(...rows);
  const count = status => users.filter(u => u.status === status).length;
  $("usersSummary").textContent = users.length
    ? `Aktywni teraz: ${count("online")}, zalogowani bez otwartego czatu: ${count("zalogowany")}, wszystkich kont: ${users.length}`
    : "";
  $("usersEmpty").classList.toggle("hidden", users.length > 0);
}

async function setBlocked(username, blocked) {
  const question = blocked
    ? `Zablokować konto ${username}? Zostanie wylogowane ze wszystkich urządzeń i nie zaloguje się, dopóki go nie odblokujesz.`
    : `Odblokować konto ${username}?`;
  if (!confirm(question)) return;
  try {
    await api(blocked ? "POST" : "DELETE", `/users/${encodeURIComponent(username)}/block`);
    await loadUsers();
  } catch (err) { alert(err.message); }
}

async function temporaryPassword(username) {
  if (!confirm(`Nadać ${username} hasło tymczasowe? Dotychczasowe hasło przestanie działać, a konto zostanie wylogowane.`)) return;
  try {
    const r = await api("POST", `/users/${encodeURIComponent(username)}/temporary-password`);
    $("tempPasswordUser").textContent = r.username;
    $("tempPassword").textContent = r.temporary_password;
    $("tempPasswordHours").textContent = r.valid_hours;
    $("tempPasswordBox").classList.remove("hidden");
    await loadUsers();
  } catch (err) { alert(err.message); }
}

// --- Archiwum wiadomości ---------------------------------------------------------------------------

const ARCHIVE_REASONS = {
  "wiek": "starsze niż próg – w czacie widoczne tylko do odczytu",
  "usunięty pokój": "z usuniętych pokoi – niewidoczne dla użytkowników",
};

const days = n => `${n} ${n === 1 ? "dzień" : "dni"}`;

function showArchive(archive) {
  $("archiveInfo").textContent = `Wiadomości starsze niż ${days(archive.after_days)} i wiadomości usuniętych pokoi ` +
    `trafiają do pliku archive.db (przy starcie serwera i co godzinę). Treść czyta się bezpośrednio z tej bazy. ` +
    `W archiwum: ${archive.total}.`;
  $("archiveStats").replaceChildren(...Object.entries(archive.by_reason).map(([reason, count]) => {
    const li = document.createElement("li");
    li.textContent = `${count} – ${ARCHIVE_REASONS[reason] || reason}`;
    return li;
  }));
  $("archiveDays").min = archive.min_days;
  $("archiveDays").max = archive.max_days;
  $("archiveDays").value = archive.after_days;
  $("archiveDays").dataset.current = archive.after_days;
  $("archiveHint").textContent = `Od ${archive.min_days} do ${archive.max_days} dni, np. 14 = dwa tygodnie ` +
    `(domyślnie ${archive.default_days}). Krótszy okres przenosi starsze wiadomości od razu; dłuższy nie przywraca ` +
    `do czatu tych, które są już w archiwum.`;
}

async function loadArchive() {
  showArchive(await api("GET", "/archive"));
}

$("archiveForm").addEventListener("submit", async e => {
  e.preventDefault();
  const wanted = Number($("archiveDays").value);
  const current = Number($("archiveDays").dataset.current);
  if (wanted < current && !confirm(`Wiadomości starsze niż ${days(wanted)} trafią do archiwum od razu ` +
      `(w czacie zostaną tylko do odczytu). Kontynuować?`)) return;
  try {
    const archive = await api("PUT", "/archive", {after_days: wanted});
    showArchive(archive);
    setResult("archiveResult", `Zapisano: archiwizacja po ${days(archive.after_days)}. ` +
      `Przeniesiono teraz: ${archive.archived_now}.`, true);
  } catch (err) { setResult("archiveResult", err.message, false); }
});

$("refreshUsers").addEventListener("click", () => loadUsers().catch(err => alert(err.message)));

// --- Dostawca tożsamości ---------------------------------------------------------------------------

const SOURCE_TEXT = {
  env: "Dostawca jest ustawiony zmiennymi środowiskowymi OIDC_* na serwerze – tutaj tylko do odczytu.",
  panel: "Dostawca jest ustawiony w tym panelu.",
};

function setSsoFormDisabled(disabled) {
  for (const el of $("ssoForm").querySelectorAll("input, button")) el.disabled = disabled;
}

function fillSsoForm(config) {
  ssoConfig = config;
  $("ssoSource").textContent = SOURCE_TEXT[config.source] || "SSO nie jest skonfigurowane.";
  $("ssoEnabled").checked = config.enabled;
  $("ssoName").value = config.provider_name;
  $("ssoIssuer").value = config.issuer;
  $("ssoClientId").value = config.client_id;
  $("ssoClientSecret").value = "";
  $("ssoClientSecret").placeholder = config.client_secret_set ? "zapisany – zostaw puste, żeby nie zmieniać" : "brak";
  $("ssoClearSecret").checked = false;
  $("ssoScopes").value = config.scopes;
  $("ssoClaim").value = config.username_claim;
  $("ssoRedirect").value = config.redirect_uri;
  $("callbackUrl").textContent = config.callback_url;
  setSsoFormDisabled(config.managed_by_env);
  if (config.secret_lost) {
    setResult("ssoResult", "Zapisanego sekretu nie da się odczytać (zmienił się klucz aplikacji) – wpisz go ponownie.", false);
  }
  $("localLogin").checked = config.local_login;
  $("localLogin").disabled = config.local_login_managed_by_env;
  if (config.local_login_managed_by_env) {
    $("localLoginNote").textContent = "Ustawione zmienną LOCAL_LOGIN na serwerze – tutaj tylko do odczytu.";
  }
}

function ssoFormData() {
  return {
    enabled: $("ssoEnabled").checked,
    provider_name: $("ssoName").value.trim(),
    issuer: $("ssoIssuer").value.trim(),
    client_id: $("ssoClientId").value.trim(),
    client_secret: $("ssoClientSecret").value,
    clear_secret: $("ssoClearSecret").checked,
    scopes: $("ssoScopes").value.trim(),
    username_claim: $("ssoClaim").value.trim(),
    redirect_uri: $("ssoRedirect").value.trim(),
  };
}

async function loadSso() {
  fillSsoForm(await api("GET", "/sso"));
}

$("testSso").addEventListener("click", async () => {
  setResult("ssoResult", "Sprawdzam…", true);
  try {
    const r = await api("POST", "/sso/test", ssoFormData());
    setResult("ssoResult", `Połączenie działa. Issuer: ${r.issuer}\nPodpis tokenów: ${r.signing_algorithms.join(", ") || "nie podano"}`, true);
  } catch (err) { setResult("ssoResult", err.message, false); }
});

$("ssoForm").addEventListener("submit", async e => {
  e.preventDefault();
  try {
    fillSsoForm(await api("PUT", "/sso", ssoFormData()));
    setResult("ssoResult", "Zapisano. Zmiana działa od razu.", true);
  } catch (err) { setResult("ssoResult", err.message, false); }
});

$("localLogin").addEventListener("change", async () => {
  const wanted = $("localLogin").checked;
  try {
    await api("PUT", "/login-settings", {local_login: wanted});
    setResult("loginResult", wanted ? "Logowanie hasłem włączone." : "Logowanie hasłem wyłączone – działa tylko SSO.", true);
  } catch (err) {
    $("localLogin").checked = !wanted;
    setResult("loginResult", err.message, false);
  }
});

// --- Administratorzy -------------------------------------------------------------------------------

async function loadAdmins() {
  const admins = await api("GET", "/admins");
  $("adminList").replaceChildren(...admins.map(a => {
    const li = document.createElement("li");
    li.textContent = `${a.username} (od ${formatTime(a.created_at)})`;
    return li;
  }));
}

$("newSetupKey").addEventListener("click", async () => {
  if (!confirm("Wygenerować jednorazowy klucz do założenia konta nowego administratora?")) return;
  try {
    const r = await api("POST", "/setup-keys");
    $("newKey").textContent = r.setup_key;
    $("newKeyHours").textContent = r.valid_hours;
    $("newKeyBox").classList.remove("hidden");
  } catch (err) { alert(err.message); }
});

showPanel().catch(() => showAuth(""));
