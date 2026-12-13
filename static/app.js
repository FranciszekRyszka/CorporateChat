"use strict";
// Interfejs CorporateChat. Dane z serwera trafiają do DOM wyłącznie przez textContent / createTextNode,
// nigdy jako HTML (ochrona przed XSS). Sesja jest w ciasteczku HttpOnly – skrypt nie ma do niej dostępu.

const PAGE = 50;
const $ = id => document.getElementById(id);
const narrowScreen = window.matchMedia("(max-width: 760px)");

// Polska odmiana liczebników: 1 osoba, 2–4 osoby, 5 osób, 22 osoby, 12 osób.
const plural = (n, one, few, many) =>
  n === 1 ? one : (n % 10 >= 2 && n % 10 <= 4 && (n % 100 < 12 || n % 100 > 14)) ? few : many;
const timeOnly = iso => new Date(iso).toLocaleTimeString("pl-PL", {hour: "2-digit", minute: "2-digit"});
const dayOnly = iso => new Date(iso).toLocaleDateString("pl-PL", {day: "2-digit", month: "2-digit"});
const fullDate = iso => new Date(iso).toLocaleString("pl-PL", {dateStyle: "long", timeStyle: "medium"});
let me = null, ws = null, current = null, rooms = [], oldestId = null;
// Reguły hasła podaje serwer (/auth/config) – podpowiedź jest zawsze zgodna z tym, co sprawdza services.py.
let passwordRules = null;

class ApiError extends Error {
  constructor(status, message, data) { super(message); this.status = status; this.data = data || {}; }
}

async function api(method, path, body) {
  const opts = {method, headers: {}, credentials: "same-origin"};
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  if (!res.ok) {
    let detail = res.statusText, data = {};
    try {
      data = await res.json();
      if (typeof data.detail === "string") detail = data.detail;
      else if (Array.isArray(data.detail)) detail = data.detail.map(d => d.msg).join("; ");
    } catch (_) { /* odpowiedź bez JSON – zostaje statusText */ }
    if (res.status === 401 && me) showLogin("Sesja wygasła – zaloguj się ponownie.");
    throw new ApiError(res.status, detail, data);
  }
  return res.status === 204 ? null : res.json();
}

// --- Logowanie -------------------------------------------------------------------------------------

function showLogin(message) {
  closeSocket();
  me = null; current = null; rooms = [];
  $("app").classList.add("hidden");
  $("auth").classList.remove("hidden");
  setAuthMode("login");
  $("authError").textContent = message || "";
}

function showApp(user) {
  me = user;
  $("me").textContent = user.username;
  $("auth").classList.add("hidden");
  $("app").classList.remove("hidden");
  $("title").textContent = "Wybierz pokój";
  $("messages").replaceChildren();
  setRoomsOpen(narrowScreen.matches);  // na telefonie zaczynamy od listy pokoi
  loadRooms();
}

function setRoomsOpen(open) {
  $("app").classList.toggle("rooms-open", open);
  $("roomsToggle").setAttribute("aria-expanded", String(open));
}

$("roomsToggle").addEventListener("click", () => setRoomsOpen(!$("app").classList.contains("rooms-open")));

async function authenticate(path, extra = {}) {
  const username = $("username").value.trim();
  const password = $("password").value;
  $("authError").textContent = "";
  try {
    const user = await api("POST", path, {username, password, ...extra});
    for (const id of ["password", "password2", "newPassword", "newPassword2"]) $(id).value = "";
    showApp(user);
  } catch (e) {
    // Hasło tymczasowe od administratora: serwer prosi o nowe hasło, zanim wpuści do czatu.
    if (e.data.password_change_required && $("authForm").dataset.mode !== "change") setAuthMode("change");
    $("authError").textContent = e.message;
  }
}

// Sposoby logowania podaje serwer: konta lokalne (nick i hasło) i/lub SSO (np. Keycloak, Authentik).
async function setupLoginOptions() {
  let config = {local_login: true, sso: null};
  try { config = await api("GET", "/auth/config"); } catch (_) { /* domyślnie tylko logowanie hasłem */ }
  $("authForm").classList.toggle("hidden", !config.local_login);
  $("ssoBtn").classList.toggle("hidden", !config.sso);
  $("ssoSeparator").classList.toggle("hidden", !(config.sso && config.local_login));
  if (config.sso) $("ssoName").textContent = config.sso.name;
  passwordRules = config.password_rules || null;
}

// Powrót z nieudanego logowania SSO: serwer przekazuje tylko stały kod, komunikat jest tutaj.
function takeSsoError() {
  const params = new URLSearchParams(location.search);
  const code = params.get("sso");
  if (code !== "error" && code !== "blocked") return "";
  history.replaceState(null, "", "/");
  return code === "blocked" ? "Konto jest zablokowane – skontaktuj się z administratorem."
                            : "Logowanie przez SSO nie powiodło się. Spróbuj ponownie.";
}

// Formularz ma dwa tryby: logowanie (domyślnie) i zakładanie konta, w którym hasło trzeba wpisać dwa razy.
// Tryby: "login" (hasło raz), "register" (hasło dwa razy) i "change" (hasło tymczasowe od administratora:
// stare hasło zostaje w polu „Hasło”, a użytkownik dwa razy podaje nowe).
function setAuthMode(mode) {
  const register = mode === "register", change = mode === "change";
  $("authForm").dataset.mode = mode;
  $("confirmGroup").classList.toggle("hidden", !register);
  $("newPasswordGroup").classList.toggle("hidden", !change);
  for (const id of ["password2", "newPassword", "newPassword2"]) $(id).value = "";
  $("password").autocomplete = register ? "new-password" : "current-password";
  // Przy błędzie wyświetla się komunikat serwera, który mówi też, czego w haśle brakuje.
  const label = change ? "Nowe hasło" : "Hasło";
  $("passwordHint").textContent = passwordRules ? `${label}: ${passwordRules}; inne niż nick.` : "";
  $("passwordHint").classList.toggle("hidden", !(register || change) || !passwordRules);
  $("loginBtn").classList.toggle("hidden", register || change);
  $("registerBtn").classList.toggle("hidden", register || change);
  $("createBtn").classList.toggle("hidden", !register);
  $("changeBtn").classList.toggle("hidden", !change);
  $("backToLoginBtn").classList.toggle("hidden", !(register || change));
  $("backToLoginBtn").textContent = change ? "Anuluj" : "Mam już konto";
  $("authError").textContent = "";
  const target = change ? $("newPassword") : register ? $("password2") : $("password");
  ($("username").value.trim() ? target : $("username")).focus();
}

function passwordsDiffer(firstId, secondId) {
  if ($(firstId).value === $(secondId).value) return false;
  $("authError").textContent = "Hasła nie są takie same – wpisz je ponownie.";
  $(secondId).value = "";
  $(secondId).focus();
  return true;
}

$("authForm").addEventListener("submit", e => {
  e.preventDefault();
  const mode = $("authForm").dataset.mode;
  if (mode === "register") {
    if (!passwordsDiffer("password", "password2")) authenticate("/users");
  } else if (mode === "change") {
    if (!passwordsDiffer("newPassword", "newPassword2")) authenticate("/auth/login", {new_password: $("newPassword").value});
  } else {
    authenticate("/auth/login");
  }
});
$("registerBtn").addEventListener("click", () => setAuthMode("register"));
$("backToLoginBtn").addEventListener("click", () => setAuthMode("login"));
$("logoutBtn").addEventListener("click", async () => {
  try { await api("POST", "/auth/logout"); } catch (_) { /* sesja mogła już wygasnąć */ }
  showLogin("");
});

// --- Pokoje i członkowie ---------------------------------------------------------------------------

const currentRoom = () => rooms.find(r => r.name === current);
const isOwner = r => Boolean(r && me && r.owner === me.username);

async function loadRooms() {
  if (!me) return;
  rooms = await api("GET", "/rooms");
  const items = rooms.map(r => {
    const li = document.createElement("li");
    li.className = r.name === current ? "active" : "";
    li.title = r.description;
    const head = document.createElement("div"); head.className = "room-head";
    const name = document.createElement("span"); name.className = "room-name"; name.textContent = "#" + r.name;
    head.appendChild(name);
    if (r.private) {
      const tag = document.createElement("span"); tag.className = "tag"; tag.textContent = "prywatny";
      head.appendChild(tag);
    }
    if (r.online > 0) {  // „lampka”: ktoś jest teraz w pokoju
      const lamp = document.createElement("span"); lamp.className = "lamp"; lamp.textContent = String(r.online);
      lamp.title = `${r.online} ${plural(r.online, "osoba", "osoby", "osób")} online`;
      head.appendChild(lamp);
    }
    li.appendChild(head);
    if (r.description) {
      const desc = document.createElement("div"); desc.className = "room-desc"; desc.textContent = r.description;
      li.appendChild(desc);
    }
    li.addEventListener("click", () => { setRoomsOpen(false); joinRoom(r.name); });
    return li;
  });
  $("rooms").replaceChildren(...items);
  updateHeader();
}

function updateHeader() {
  const r = currentRoom();
  $("desc").textContent = r ? r.description : "";
  const info = [];
  if (r) {
    info.push(`${r.members} ${plural(r.members, "osoba", "osoby", "osób")}`);
    if (r.owner !== "system") info.push("właściciel: " + r.owner);
    if (r.private) info.push("pokój prywatny");
  }
  $("roomInfo").textContent = info.join(" · ");
  $("deleteRoom").classList.toggle("hidden", !isOwner(r));
  $("toggleMembers").classList.toggle("hidden", !r);
  $("inviteForm").classList.toggle("hidden", !isOwner(r));
}

async function loadMembers() {
  if (!current || $("members").classList.contains("hidden")) return;
  const list = await api("GET", `/rooms/${encodeURIComponent(current)}/members`);
  const items = list.map(m => {
    const li = document.createElement("li");
    const dot = document.createElement("span"); dot.className = "dot" + (m.online ? " on" : "");
    li.append(dot, document.createTextNode(m.username));
    return li;
  });
  $("memberList").replaceChildren(...items);
}

// --- Wiadomości ------------------------------------------------------------------------------------

function buildMessage(m) {
  const div = document.createElement("div");
  div.className = "msg " + m.type;
  if (m.type === "message" && me && m.user === me.username) div.classList.add("mine");
  if (m.id != null) div.dataset.id = m.id;
  if (m.archived) div.classList.add("archived");
  const ts = document.createElement("span"); ts.className = "ts";
  ts.textContent = m.archived ? dayOnly(m.ts) : timeOnly(m.ts);  // archiwum: starsze niż 30 dni – data zamiast godziny
  ts.title = fullDate(m.ts);
  const body = document.createElement("span"); body.className = "body";
  if (m.type === "message") {
    const u = document.createElement("span"); u.className = "user"; u.textContent = m.user;
    if (m.archived) {
      const tag = document.createElement("span"); tag.className = "tag"; tag.textContent = "archiwum";
      tag.title = "Wiadomość z archiwum – tylko do odczytu";
      u.append(" ", tag);
    }
    body.appendChild(u);
  }
  body.appendChild(document.createTextNode(m.text));
  div.append(ts, body);
  // Wiadomości z archiwum są tylko do odczytu – bez przycisku „Usuń”.
  if (m.type === "message" && !m.archived && (m.user === me.username || isOwner(currentRoom()))) {
    const del = document.createElement("button"); del.className = "del"; del.type = "button"; del.textContent = "Usuń";
    del.addEventListener("click", () => deleteMessage(m.id));
    div.appendChild(del);
  }
  return div;
}

function trackOldest(m) {
  if (m.type === "message" && (oldestId === null || m.id < oldestId)) oldestId = m.id;
}

function render(m) {
  const box = $("messages");
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  trackOldest(m);
  box.appendChild(buildMessage(m));
  if (atBottom || (me && m.user === me.username)) box.scrollTop = box.scrollHeight;
}

function localNotice(text, type = "error") {
  render({type, id: null, user: "system", text, ts: new Date().toISOString()});
}

function showLoadOlder(show) {
  let btn = $("loadOlder");
  if (show && !btn) {
    btn = document.createElement("button");
    btn.id = "loadOlder"; btn.textContent = "Załaduj starsze";
    btn.addEventListener("click", loadOlder);
    $("messages").prepend(btn);
  } else if (!show && btn) {
    btn.remove();
  }
}

async function loadOlder() {
  if (oldestId === null) return;
  const room = current;
  const older = await api("GET", `/rooms/${encodeURIComponent(room)}/messages?limit=${PAGE}&before_id=${oldestId}`);
  if (room !== current) return;
  const box = $("messages");
  const prevHeight = box.scrollHeight;
  const anchor = $("loadOlder") ? $("loadOlder").nextSibling : box.firstChild;
  for (const m of older) {
    trackOldest(m);
    box.insertBefore(buildMessage(m), anchor);
  }
  box.scrollTop += box.scrollHeight - prevHeight;
  showLoadOlder(older.length === PAGE);
}

async function deleteMessage(id) {
  if (!confirm("Usunąć wiadomość?")) return;
  try { await api("DELETE", `/messages/${id}`); } catch (e) { alert(e.message); }
}

// --- WebSocket -------------------------------------------------------------------------------------

function setInputEnabled(on) { $("text").disabled = $("sendBtn").disabled = !on; }

function closeSocket() {
  if (ws) { ws.onclose = null; ws.close(); ws = null; }
  setInputEnabled(false);
}

async function joinRoom(room) {
  closeSocket();
  current = room; oldestId = null;
  $("title").textContent = "#" + room;
  $("messages").replaceChildren();
  updateHeader();

  let historyCount = 0, live = false;
  const proto = location.protocol === "https:" ? "wss" : "ws";
  // Tożsamość ustala serwer z ciasteczka sesji wysyłanego przy połączeniu – adres nie zawiera nicku.
  const sock = new WebSocket(`${proto}://${location.host}/ws/${encodeURIComponent(room)}`);
  ws = sock;
  sock.onopen = () => { setInputEnabled(true); $("text").focus(); };
  sock.onmessage = e => {
    const m = JSON.parse(e.data);
    // Serwer najpierw wysyła historię, a pierwszym zdarzeniem "system" jest nasze dołączenie.
    if (!live && m.type === "message") historyCount++;
    if (!live && m.type !== "message") { live = true; showLoadOlder(historyCount === PAGE); }
    if (m.type === "deleted") {
      const el = document.querySelector(`#messages .msg[data-id="${Number(m.id)}"]`);
      if (el) el.remove();
      return;
    }
    render(m);
    if (m.type === "system") { loadRooms(); loadMembers(); }
  };
  sock.onclose = e => {
    if (ws !== sock) return;
    ws = null;
    setInputEnabled(false);
    if (e.code === 4401) {  // wylogowanie, blokada konta albo zmiana hasła przez administratora
      showLogin(e.reason && e.reason !== "Wylogowano" ? `${e.reason}.` : "Sesja wygasła – zaloguj się ponownie.");
      return;
    }
    if (e.code === 4410) {
      current = null;
      $("title").textContent = "Pokój został usunięty";
      loadRooms();
      return;
    }
    localNotice(e.code >= 4000 && e.reason ? `Rozłączono: ${e.reason}` : "Rozłączono");
  };
  await loadRooms();
  await loadMembers();
}

$("send").addEventListener("submit", e => {
  e.preventDefault();
  const t = $("text").value.trim();
  if (t && ws && ws.readyState === WebSocket.OPEN) { ws.send(t); $("text").value = ""; }
});

$("newRoom").addEventListener("submit", async e => {
  e.preventDefault();
  const name = $("roomName").value.trim();
  if (!name) return;
  try {
    const r = await api("POST", "/rooms", {
      name, description: $("roomDesc").value.trim(), private: $("roomPrivate").checked,
    });
    $("roomName").value = ""; $("roomDesc").value = ""; $("roomPrivate").checked = false;
    await loadRooms();
    joinRoom(r.name);
  } catch (err) { alert(err.message); }
});

$("inviteForm").addEventListener("submit", async e => {
  e.preventDefault();
  const username = $("inviteName").value.trim();
  if (!username || !current) return;
  try {
    await api("POST", `/rooms/${encodeURIComponent(current)}/members`, {username});
    $("inviteName").value = "";
    await loadMembers();
    await loadRooms();
  } catch (err) { alert(err.message); }
});

$("deleteRoom").addEventListener("click", async () => {
  if (!current || !confirm(`Usunąć pokój #${current} razem z historią?`)) return;
  try { await api("DELETE", `/rooms/${encodeURIComponent(current)}`); } catch (e) { alert(e.message); }
});

$("toggleMembers").addEventListener("click", () => {
  const open = $("members").classList.toggle("hidden") === false;
  $("toggleMembers").setAttribute("aria-expanded", String(open));
  loadMembers();
});

// Odświeżanie liczników online; błędy (np. wygasła sesja) obsługuje już api(), więc tu je pomijamy.
setInterval(() => { if (me) { loadRooms().catch(() => {}); loadMembers().catch(() => {}); } }, 5000);

const ssoError = takeSsoError();
setupLoginOptions();
api("GET", "/auth/me").then(showApp).catch(() => showLogin(ssoError));
