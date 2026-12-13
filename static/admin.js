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

async function showAuth(message) {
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
  await Promise.all([loadUsers(), loadSso(), loadAdmins()]);
}

// --- Zalogowani użytkownicy ------------------------------------------------------------------------

async function loadUsers() {
  const users = await api("GET", "/users");
  const rows = users.map(u => {
    const tr = document.createElement("tr");
    const name = cell(u.username);
    if (u.admin) name.appendChild(badge("admin", "admin"));
    const method = cell("");
    method.appendChild(badge(u.method === "sso" ? "SSO" : "hasło", u.method === "sso" ? "sso" : ""));
    const actions = document.createElement("td");
    const revoke = document.createElement("button");
    revoke.type = "button";
    revoke.className = "secondary";
    revoke.textContent = "Wyloguj";
    revoke.addEventListener("click", () => revokeSessions(u.username));
    actions.appendChild(revoke);
    tr.append(name, method, cell(String(u.sessions)), cell(formatTime(u.last_login)),
              cell(u.online_rooms.length ? u.online_rooms.map(r => "#" + r).join(", ") : "–"), actions);
    return tr;
  });
  $("usersTable").replaceChildren(...rows);
  $("usersEmpty").classList.toggle("hidden", users.length > 0);
}

async function revokeSessions(username) {
  if (!confirm(`Wylogować ${username} ze wszystkich urządzeń?`)) return;
  try {
    await api("DELETE", `/users/${encodeURIComponent(username)}/sessions`);
    await loadUsers();
  } catch (err) { alert(err.message); }
}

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
