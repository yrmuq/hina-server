const I18N = {
  en: {
    subtitle: "Administration",
    theme_auto: "System theme",
    theme_light: "Light",
    theme_dark: "Dark",
    sign_in: "Sign in",
    setup_title: "Create the first administrator",
    setup_proof: "Server setup code",
    setup_proof_hint: "Copy the one-time code from setup-code.txt in Hina’s data folder.",
    setup_login: "Administrator login",
    setup_login_hint: "Use 2–64 letters (A–Z), digits, dots, underscores or hyphens.",
    setup_password: "Password (at least 12 characters)",
    setup_repeat: "Repeat password",
    setup_next: "Set up two-factor authentication",
    setup_scan: "Scan this QR code in your authenticator. Enter the code within 10 minutes.",
    setup_code: "Six-digit code",
    setup_create: "Create administrator and sign in",
    setup_back: "Start over",
    setup_mismatch: "The passwords do not match.",
    setup_invalid: "Check the login and password. Passwords must fit in 256 bytes.",
    setup_denied: "Check the setup code in setup-code.txt.",
    setup_wrong: "Check the six digits. If the QR code expired, start over.",
    setup_busy: "Too many attempts. Wait a few minutes before trying again.",
    setup_error: "Could not reach the server. Reload the page.",
    sign_out: "Sign out",
    new_invite: "New invitation (h)",
    refresh: "Refresh",
    purge_trash: "Purge expired trash",
    tab_status: "Status",
    tab_users: "Users",
    tab_devices: "Sessions & Tokens",
    tab_settings: "Settings & Notifications",
    tab_log: "Security Log",
    server_id: "Server ID",
    version: "Version",
    uptime: "Uptime",
    storage: "Storage",
    users: "Users",
    projects: "Projects",
    tasks: "Active tasks",
    trashed: "In trash",
    invites: "Active invites",
    queues: "Push / Webhook queue",
    enable: "Enable",
    disable: "Disable",
    delete_user: "Delete user",
    revoke_all: "Revoke sessions",
    set_quota: "Quota (MB)",
    disconnect: "Revoke",
    save_settings: "Save settings",
    trash_days: "Trash retention (days)",
    log_days: "Security log retention (days)",
    default_quota: "Default user storage quota (MB)",
    max_projects: "Max projects per user",
    notifications_title: "Push transports",
    test_push: "Test configured push",
    ntfy_label: "UnifiedPush / ntfy",
    fcm_label: "Firebase Cloud Messaging",
    direct_label: "Direct long-poll",
    configured: "Configured",
    not_configured: "Not configured",
    enabled: "Enabled",
    disabled: "Disabled",
    copy: "Copy",
    copied: "Copied",
    copy_invite: "One-time invitation code (auto-clears in 60s):",
    copy_recovery: "One-time recovery code (auto-clears in 60s):",
    purged_msg: "Expired trash items purged:",
    cleared_msg: "Queue items cleared:",
    saved_msg: "Settings saved",
    confirm_op: "Confirm action?",
    confirm_delete_user: "Permanently delete user and all their data?",
    never_expires: "no expiration",
    all_projects: "all projects",
    reset_2fa: "Reset 2FA",
    webhook_allow: "Allowed LAN webhook origins",
    add_origin: "Add origin",
    prev_page: "Prev",
    next_page: "Next",
    search: "Search…",
    all_kinds: "All types",
    pending_invites: "Unused invitations",
    webhook_queue_title: "Pending webhook deliveries",
    push_queue_title: "Pending push wakes",
    clear_queue: "Clear queue",
    retry: "Retry",
    remove: "Remove",
    all_actions: "All actions",
    errors_only: "Alerts & errors only",
    generate_2fa: "Generate 2FA key",
    extend_session: "Extend session",
    session_extended: "Session extended by 15 min",
    invalid_origin_hint: "Enter http(s)://host[:port] without path or credentials",
    push_device_target: "Test device (optional)",
    admin_creds_title: "Admin password & 2FA",
    current_pw: "Current password",
    current_totp: "Current TOTP (6 digits)",
    new_pw: "New password (12+ chars, optional)",
    new_secret: "New 2FA Base32 secret (32 chars, optional)",
    new_totp: "New TOTP confirmation (6 digits)",
    update_admin: "Update admin credentials",
    creds_updated: "Admin credentials updated",
    session_warn: "Session expires in ~2 minutes. Save changes before reload."
  },
  ru: {
    subtitle: "Администрирование",
    theme_auto: "Системная тема",
    theme_light: "Светлая",
    theme_dark: "Тёмная",
    sign_in: "Войти",
    setup_title: "Первый администратор",
    setup_proof: "Код настройки сервера",
    setup_proof_hint: "Скопируй одноразовый код из файла setup-code.txt в папке данных Hina.",
    setup_login: "Логин администратора",
    setup_login_hint: "От 2 до 64 символов. Подойдут латинские буквы, цифры, точка, дефис и подчёркивание.",
    setup_password: "Пароль (от 12 символов)",
    setup_repeat: "Повтори пароль",
    setup_next: "Настроить двухфакторную защиту",
    setup_scan: "Отсканируй QR-код в приложении для двухфакторной защиты. Введи код в течение 10 минут.",
    setup_code: "Шесть цифр из приложения",
    setup_create: "Создать администратора и войти",
    setup_back: "Начать заново",
    setup_mismatch: "Пароли не совпадают.",
    setup_invalid: "Проверь логин и пароль. Длина пароля ограничена 256 байтами.",
    setup_denied: "Проверь код из файла setup-code.txt.",
    setup_wrong: "Проверь шесть цифр. Если время вышло, начни заново.",
    setup_busy: "Слишком много попыток. Попробуй через несколько минут.",
    setup_error: "Сервер не ответил. Обнови страницу.",
    sign_out: "Выйти",
    new_invite: "Новое приглашение (ч)",
    refresh: "Обновить",
    purge_trash: "Очистить просроченную корзину",
    tab_status: "Состояние",
    tab_users: "Пользователи",
    tab_devices: "Сессии и токены",
    tab_settings: "Настройки и уведомления",
    tab_log: "Журнал безопасности",
    server_id: "ID сервера",
    version: "Версия",
    uptime: "Аптайм",
    storage: "Хранилище",
    users: "Пользователи",
    projects: "Проекты",
    tasks: "Активных задач",
    trashed: "В корзине",
    invites: "Активных инвайтов",
    queues: "Очередь Push / Webhooks",
    enable: "Включить",
    disable: "Отключить",
    delete_user: "Удалить",
    revoke_all: "Сбросить сессии",
    set_quota: "Квота (МБ)",
    disconnect: "Отозвать",
    save_settings: "Сохранить настройки",
    trash_days: "Хранение корзины (дней)",
    log_days: "Хранение журнала безопасности (дней)",
    default_quota: "Квота хранилища по умолчанию (МБ)",
    max_projects: "Макс. проектов на пользователя",
    notifications_title: "Транспорты уведомлений",
    test_push: "Проверить настроенные пуши",
    ntfy_label: "UnifiedPush / ntfy",
    fcm_label: "Firebase Cloud Messaging",
    direct_label: "Прямое соединение",
    configured: "Настроен",
    not_configured: "Не настроен",
    enabled: "Включён",
    disabled: "Отключён",
    copy: "Копировать",
    copied: "Скопировано",
    copy_invite: "Одноразовый код приглашения (скроется через 60 сек):",
    copy_recovery: "Одноразовый код восстановления (скроется через 60 сек):",
    purged_msg: "Удалено просроченных записей из корзины:",
    cleared_msg: "Очищено элементов очереди:",
    saved_msg: "Настройки сохранены",
    confirm_op: "Подтвердить действие?",
    confirm_delete_user: "Удалить пользователя и все его данные навсегда?",
    never_expires: "без срока",
    all_projects: "все проекты",
    reset_2fa: "Сбросить 2FA",
    webhook_allow: "Разрешённые локальные адреса вебхуков",
    add_origin: "Добавить адрес",
    prev_page: "Назад",
    next_page: "Далее",
    search: "Поиск…",
    all_kinds: "Все типы",
    pending_invites: "Неиспользованные приглашения",
    webhook_queue_title: "Очередь вебхуков",
    push_queue_title: "Очередь push-уведомлений",
    clear_queue: "Очистить очередь",
    retry: "Повторить",
    remove: "Убрать",
    all_actions: "Все действия",
    errors_only: "Только ошибки и тревоги",
    generate_2fa: "Сгенерировать 2FA-ключ",
    extend_session: "Продлить сессию",
    session_extended: "Сессия продлена на 15 мин",
    invalid_origin_hint: "Укажи http(s)://хост[:порт] без пути и пароля",
    push_device_target: "Устройство для проверки (опционально)",
    admin_creds_title: "Пароль и 2FA администратора",
    current_pw: "Текущий пароль",
    current_totp: "Текущий TOTP (6 цифр)",
    new_pw: "Новый пароль (12+ символов, опционально)",
    new_secret: "Новый 2FA-ключ Base32 (32 символа, опционально)",
    new_totp: "Подтверждение нового TOTP (6 цифр)",
    update_admin: "Обновить вход админа",
    creds_updated: "Данные администратора обновлены",
    session_warn: "Сессия истечёт примерно через 2 минуты. Сохрани изменения."
  }
};

const el = (s) => document.querySelector(s);
let token = null;
let lastData = null;
let currentTab = "status";
let usersOffset = 0;
let usersQuery = "";
let devicesOffset = 0;
let devicesKind = "";
let devicesQuery = "";
let logOffset = 0;
let logQuery = "";
let logAction = "";
let logErrorsOnly = false;
let invitesOffset = 0;
let warnTimer = null;
let expireTimer = null;

function listParams(extra = {}) {
  return {
    usersOffset,
    usersQuery,
    devicesOffset,
    devicesKind,
    devicesQuery,
    logOffset,
    logQuery,
    logAction,
    logErrorsOnly,
    invitesOffset,
    ...extra
  };
}

function scheduleSessionTimers() {
  clearTimeout(warnTimer);
  clearTimeout(expireTimer);
  const w = el("#sessionWarn");
  if (w) { w.hidden = true; w.replaceChildren(); }
  warnTimer = setTimeout(() => {
    const box = el("#sessionWarn");
    if (!box) return;
    box.hidden = false;
    box.replaceChildren();
    const sp = document.createElement("span");
    sp.textContent = t("session_warn") + " ";
    const ext = document.createElement("button");
    ext.type = "button";
    ext.className = "secondary";
    ext.textContent = t("extend_session");
    ext.onclick = async () => {
      ext.disabled = true;
      try {
        const r = await request("/manage", { action: "renew_session" });
        token = r.token;
        scheduleSessionTimers();
        el("#alert").textContent = t("session_extended");
      } catch (e) {
        ext.disabled = false;
        throw e;
      }
    };
    box.append(sp, ext);
  }, 780000);
  expireTimer = setTimeout(() => location.reload(), 900000);
}

function renderQrSvg(qr) {
  if (!qr || !qr.rows || !qr.size) return null;
  const ns = "http://www.w3.org/2000/svg";
  const quiet = 4;
  const dim = qr.size + quiet * 2;
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${dim} ${dim}`);
  svg.setAttribute("width", "180");
  svg.setAttribute("height", "180");
  const bg = document.createElementNS(ns, "rect");
  bg.setAttribute("width", String(dim));
  bg.setAttribute("height", String(dim));
  bg.setAttribute("fill", "#ffffff");
  svg.append(bg);
  for (let r = 0; r < qr.size; r++) {
    const row = qr.rows[r];
    for (let c = 0; c < row.length; c++) {
      if (row[c] === "1") {
        const px = document.createElementNS(ns, "rect");
        px.setAttribute("x", String(c + quiet));
        px.setAttribute("y", String(r + quiet));
        px.setAttribute("width", "1");
        px.setAttribute("height", "1");
        px.setAttribute("fill", "#000000");
        svg.append(px);
      }
    }
  }
  return svg;
}

function resolveLang() {
  const pref = localStorage.getItem("hina_admin_lang") || "auto";
  if (pref === "ru" || pref === "en") return pref;
  return (navigator.language || "en").toLowerCase().startsWith("ru") ? "ru" : "en";
}

function t(key) {
  const lang = resolveLang();
  return (I18N[lang] && I18N[lang][key]) || I18N.en[key] || key;
}

function applyTheme() {
  const pref = localStorage.getItem("hina_admin_theme") || "auto";
  const dark = pref === "dark" || (pref === "auto" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}

function applyI18n() {
  document.querySelectorAll("[data-i18n]").forEach((node) => {
    node.textContent = t(node.dataset.i18n);
  });
  if (lastData) renderPanel();
}

function fmtBytes(b) {
  if (!b) return "0 B";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  let n = Number(b);
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(i === 0 ? 0 : 1) + " " + u[i];
}

function fmtUptime(s) {
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  return (d ? d + "d " : "") + h + "h " + m + "m";
}

function mkCopyBtn(textToCopy) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "secondary";
  b.textContent = t("copy");
  b.onclick = async () => {
    try {
      await navigator.clipboard.writeText(textToCopy);
      b.textContent = t("copied");
      setTimeout(() => { b.textContent = t("copy"); }, 1500);
    } catch {}
  };
  return b;
}

function showSecretBanner(label, value) {
  clearTimeout(window._invTimer);
  const box = el("#inviteOut");
  box.hidden = false;
  box.replaceChildren();
  const txt = document.createElement("span");
  txt.textContent = label + " " + value + " ";
  box.append(txt, mkCopyBtn(value));
  window._invTimer = setTimeout(() => { box.hidden = true; box.replaceChildren(); }, 60000);
}

async function request(path, body) {
  el("#alert").textContent = "";
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const response = await fetch(path, { method: "POST", headers, body: JSON.stringify(body) });
  if (response.status === 401 && token) location.reload();
  if (!response.ok) {
    let detail = "";
    try { const j = await response.json(); detail = j.code ? " · " + j.code + (j.error ? " (" + j.error + ")" : "") : ""; } catch {}
    throw Object.assign(Error("HTTP " + response.status + detail), {status: response.status});
  }
  return response.json();
}

window.onunhandledrejection = (ev) => { el("#alert").textContent = ev.reason.message || String(ev.reason); };

async function manage(payload) {
  const merged = payload.action === "logout" ? payload : listParams(payload);
  const res = await request("/manage", merged);
  if (res.invite) {
    showSecretBanner(t("copy_invite"), res.invite);
    await manage({ action: "list" });
    return;
  }
  if (res.recoveryCode) {
    showSecretBanner(t("copy_recovery"), res.recoveryCode);
    await manage({ action: "list" });
    return;
  }
  if (typeof res.purged === "number") {
    el("#alert").textContent = t("purged_msg") + " " + res.purged;
    await manage({ action: "list" });
    return;
  }
  if (typeof res.cleared === "number") {
    el("#alert").textContent = t("cleared_msg") + " " + res.cleared;
    await manage({ action: "list" });
    return;
  }
  if (res.credentialsUpdated) {
    el("#alert").textContent = t("creds_updated");
    return;
  }
  if (res.pushTest) {
    el("#alert").textContent = `ntfy: ${res.pushTest.ntfy} · Firebase: ${res.pushTest.firebase}`;
    return;
  }
  if (res.secret && res.otpauth) {
    return res;
  }
  lastData = res;
  renderPanel();
}

function mkPager(offset, limit, total, onChange) {
  if (total <= limit) return null;
  const nav = document.createElement("div");
  nav.className = "controls";
  const prev = document.createElement("button");
  prev.className = "secondary";
  prev.textContent = t("prev_page");
  prev.disabled = offset <= 0;
  prev.onclick = () => onChange(Math.max(0, offset - limit));
  const info = document.createElement("span");
  info.className = "meta";
  info.textContent = `${offset + 1}–${Math.min(offset + limit, total)} / ${total}`;
  const next = document.createElement("button");
  next.className = "secondary";
  next.textContent = t("next_page");
  next.disabled = offset + limit >= total;
  next.onclick = () => onChange(offset + limit);
  nav.append(prev, info, next);
  return nav;
}

function renderPanel() {
  const pg = lastData.pagination || {
    usersOffset: 0, usersLimit: 50, totalUsers: lastData.users.length,
    devicesOffset: 0, devicesLimit: 50, totalDevices: lastData.devices.length,
    logOffset: 0, logLimit: 50, totalLog: lastData.log.length
  };
  const tabsEl = el("#tabs");
  tabsEl.replaceChildren();
  const defs = [
    ["status", t("tab_status")],
    ["users", t("tab_users") + " (" + lastData.status.totalUsers + ")"],
    ["devices", t("tab_devices") + " (" + lastData.status.totalDevices + ")"],
    ["settings", t("tab_settings")],
    ["log", t("tab_log")]
  ];
  for (const [id, label] of defs) {
    const b = document.createElement("button");
    b.textContent = label;
    if (currentTab === id) b.className = "active";
    b.onclick = () => { currentTab = id; renderPanel(); };
    tabsEl.append(b);
  }
  const view = el("#view");
  view.replaceChildren();

  if (currentTab === "status") {
    const s = lastData.status;
    const grid = document.createElement("div");
    grid.className = "grid";
    const cards = [
      [t("version"), s.version],
      [t("uptime"), fmtUptime(s.uptimeSeconds)],
      [t("storage"), fmtBytes(s.totalStorageBytes) + " (" + s.storageBackend + ")"],
      [t("users"), s.totalUsers],
      [t("projects"), s.totalProjects],
      [t("tasks"), s.totalTasks],
      [t("trashed"), s.trashedTasks],
      [t("invites"), s.pendingInvitations],
      [t("queues"), s.pushQueue + " / " + s.webhookQueue]
    ];
    for (const [k, v] of cards) {
      const box = document.createElement("div");
      box.className = "stat";
      const sp = document.createElement("span"); sp.textContent = k;
      const st = document.createElement("strong"); st.textContent = String(v);
      box.append(sp, st);
      grid.append(box);
    }
    const idLine = document.createElement("div");
    idLine.className = "controls";
    const idText = document.createElement("span");
    idText.className = "meta";
    idText.textContent = t("server_id") + ": " + s.serverId;
    idLine.append(idText, mkCopyBtn(s.serverId));
    view.append(grid, idLine);

    // Webhook queue inspection + clear
    const whH = document.createElement("h2");
    whH.textContent = `${t("webhook_queue_title")} (${s.webhookQueue})`;
    const whCtrl = document.createElement("div");
    whCtrl.className = "controls";
    const whClear = document.createElement("button");
    whClear.className = "secondary";
    whClear.textContent = t("clear_queue");
    whClear.disabled = s.webhookQueue === 0;
    whClear.onclick = () => { if (confirm(t("confirm_op"))) manage({ action: "clear_webhook_queue" }); };
    whCtrl.append(whClear);
    view.append(whH, whCtrl);
    for (const q of (lastData.webhookQueueItems || [])) {
      const r = document.createElement("div");
      r.className = "card-row";
      const left = document.createElement("div");
      left.textContent = `${q.webhookName} · ${q.eventName} · #${q.attempts}`;
      const meta = document.createElement("div");
      meta.className = "meta";
      meta.textContent = [q.lastError || "", new Date(q.nextDue).toLocaleString()].filter(Boolean).join(" · ");
      left.append(meta);
      const acts = document.createElement("div");
      acts.className = "controls";
      const rb = document.createElement("button");
      rb.className = "secondary";
      rb.textContent = t("retry");
      rb.onclick = () => manage({ action: "retry_webhook_item", id: q.id });
      const db = document.createElement("button");
      db.className = "danger";
      db.textContent = "×";
      db.onclick = () => manage({ action: "delete_webhook_item", id: q.id });
      acts.append(rb, db);
      r.append(left, acts);
      view.append(r);
    }

    // Push queue inspection + clear
    const pH = document.createElement("h2");
    pH.textContent = `${t("push_queue_title")} (${s.pushQueue})`;
    const pCtrl = document.createElement("div");
    pCtrl.className = "controls";
    const pClear = document.createElement("button");
    pClear.className = "secondary";
    pClear.textContent = t("clear_queue");
    pClear.disabled = s.pushQueue === 0;
    pClear.onclick = () => { if (confirm(t("confirm_op"))) manage({ action: "clear_push_queue" }); };
    pCtrl.append(pClear);
    view.append(pH, pCtrl);
    for (const q of (lastData.pushQueueItems || [])) {
      const r = document.createElement("div");
      r.className = "card-row";
      const left = document.createElement("div");
      left.textContent = [q.login || "", q.projectName || "", q.provider, `#${q.attempts}`].filter(Boolean).join(" · ");
      const meta = document.createElement("div");
      meta.className = "meta";
      meta.textContent = [q.lastError || "", new Date(q.due).toLocaleString()].filter(Boolean).join(" · ");
      left.append(meta);
      const acts = document.createElement("div");
      acts.className = "controls";
      const rb = document.createElement("button");
      rb.className = "secondary";
      rb.textContent = t("retry");
      rb.onclick = () => manage({ action: "retry_push_item", root: q.root, family: q.family });
      const db = document.createElement("button");
      db.className = "danger";
      db.textContent = "×";
      db.onclick = () => manage({ action: "delete_push_item", root: q.root, family: q.family });
      acts.append(rb, db);
      r.append(left, acts);
      view.append(r);
    }
  } else if (currentTab === "users") {
    const filterBar = document.createElement("div");
    filterBar.className = "controls";
    const searchInp = document.createElement("input");
    searchInp.type = "search";
    searchInp.placeholder = t("search");
    searchInp.value = usersQuery;
    const goBtn = document.createElement("button");
    goBtn.className = "secondary";
    goBtn.textContent = t("refresh");
    goBtn.onclick = () => { usersQuery = searchInp.value.trim(); usersOffset = 0; manage({ action: "list" }); };
    filterBar.append(searchInp, goBtn);
    view.append(filterBar);

    for (const u of lastData.users) {
      const row = document.createElement("div");
      row.className = "card-row";
      const info = document.createElement("div");
      const title = document.createElement("strong");
      title.textContent = u.login + " ";
      const badge = document.createElement("span");
      badge.className = "badge" + (u.disabled ? " off" : "");
      badge.textContent = u.disabled ? t("disabled") : t("enabled");
      const meta = document.createElement("div");
      meta.className = "meta";
      const quotaLabel = u.quotaBytes ? fmtBytes(u.quotaBytes) : (lastData.settings.defaultQuotaMb + " MB (default)");
      meta.textContent = `${t("projects")}: ${u.projects} · ${t("tasks")}: ${u.tasks} · ${t("storage")}: ${fmtBytes(u.usedBytes)} / ${quotaLabel} · Sessions: ${u.sessions}`;
      info.append(title, badge, meta);

      const actions = document.createElement("div");
      actions.className = "controls";
      const toggleBtn = document.createElement("button");
      toggleBtn.className = "secondary";
      toggleBtn.textContent = u.disabled ? t("enable") : t("disable");
      toggleBtn.onclick = () => {
        if (confirm(t("confirm_op"))) manage({ action: u.disabled ? "enable" : "disable", id: u.id });
      };
      const revokeBtn = document.createElement("button");
      revokeBtn.className = "secondary";
      revokeBtn.textContent = t("revoke_all");
      revokeBtn.onclick = () => {
        if (confirm(t("confirm_op"))) manage({ action: "revoke", id: u.id });
      };
      const quotaBtn = document.createElement("button");
      quotaBtn.className = "secondary";
      quotaBtn.textContent = t("set_quota");
      quotaBtn.onclick = () => {
        const cur = u.quotaBytes ? Math.round(u.quotaBytes / 1048576) : 0;
        const val = prompt(t("set_quota") + " (0 = default)", String(cur));
        if (val !== null && /^\d+$/.test(val.trim())) {
          manage({ action: "set_quota", id: u.id, quotaMb: Number(val.trim()) });
        }
      };
      const resetBtn = document.createElement("button");
      resetBtn.className = "secondary";
      resetBtn.textContent = t("reset_2fa");
      resetBtn.onclick = () => {
        if (confirm(t("confirm_op"))) manage({ action: "reset_user_2fa", id: u.id });
      };
      const delBtn = document.createElement("button");
      delBtn.className = "danger";
      delBtn.textContent = t("delete_user");
      delBtn.onclick = () => {
        if (confirm(t("confirm_delete_user"))) manage({ action: "delete_user", id: u.id });
      };
      actions.append(quotaBtn, resetBtn, toggleBtn, revokeBtn, delBtn);
      row.append(info, actions);
      view.append(row);
    }
    const uPager = mkPager(pg.usersOffset, pg.usersLimit, pg.totalUsers, (nextOff) => {
      usersOffset = nextOff;
      manage({ action: "list" });
    });
    if (uPager) view.append(uPager);

    const invs = lastData.invitations || [];
    const totalInvs = pg.totalInvites != null ? pg.totalInvites : invs.length;
    if (totalInvs > 0) {
      const invH = document.createElement("h2");
      invH.textContent = `${t("pending_invites")} (${totalInvs})`;
      view.append(invH);
      for (const inv of invs) {
        const r = document.createElement("div");
        r.className = "card-row";
        const meta = document.createElement("div");
        meta.className = "meta";
        meta.textContent = `${inv.digest.slice(0, 12)}… · exp ${new Date(inv.expires).toLocaleString()}`;
        const rb = document.createElement("button");
        rb.className = "danger";
        rb.textContent = t("disconnect");
        rb.onclick = () => {
          if (confirm(t("confirm_op"))) manage({ action: "revoke_invite", digest: inv.digest });
        };
        r.append(meta, rb);
        view.append(r);
      }
      const invPager = mkPager(pg.invitesOffset || 0, pg.invitesLimit || 25, totalInvs, (nextOff) => {
        invitesOffset = nextOff;
        manage({ action: "list" });
      });
      if (invPager) view.append(invPager);
    }
  } else if (currentTab === "devices") {
    const filterBar = document.createElement("div");
    filterBar.className = "controls";
    const kindSel = document.createElement("select");
    for (const [val, lbl] of [["", t("all_kinds")], ["native", "Native"], ["api", "API"], ["mcp", "MCP"]]) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = lbl;
      kindSel.append(opt);
    }
    kindSel.value = devicesKind;
    kindSel.onchange = () => { devicesKind = kindSel.value; devicesOffset = 0; manage({ action: "list" }); };
    const searchInp = document.createElement("input");
    searchInp.type = "search";
    searchInp.placeholder = t("search");
    searchInp.value = devicesQuery;
    const goBtn = document.createElement("button");
    goBtn.className = "secondary";
    goBtn.textContent = t("refresh");
    goBtn.onclick = () => { devicesQuery = searchInp.value.trim(); devicesOffset = 0; manage({ action: "list" }); };
    filterBar.append(kindSel, searchInp, goBtn);
    view.append(filterBar);

    for (const d of lastData.devices) {
      const row = document.createElement("div");
      row.className = "card-row";
      const info = document.createElement("div");
      const main = document.createElement("strong");
      main.textContent = [d.login, d.label || d.kind, d.kind.toUpperCase()].join(" · ");
      const meta = document.createElement("div");
      meta.className = "meta";
      const scopeTxt = d.kind === "native" ? "" : (d.allProjects ? t("all_projects") : ((d.projectNames || []).join(", ") || d.scope || ""));
      const perms = Array.isArray(d.permissions) && d.permissions.length ? d.permissions.join(", ") : (d.write ? "read/write" : "read-only");
      const lastUsed = d.lastUsedAt ? " · used " + new Date(d.lastUsedAt).toLocaleString() : "";
      const exp = d.expires ? "exp " + new Date(d.expires).toLocaleString() : t("never_expires");
      meta.textContent = [scopeTxt, perms, exp].filter(Boolean).join(" · ") + lastUsed;
      info.append(main, meta);
      const btn = document.createElement("button");
      btn.className = "danger";
      btn.textContent = t("disconnect");
      btn.onclick = () => {
        if (confirm(t("confirm_op"))) manage({ action: "revoke_device", id: d.id });
      };
      row.append(info, btn);
      view.append(row);
    }
    const dPager = mkPager(pg.devicesOffset, pg.devicesLimit, pg.totalDevices, (nextOff) => {
      devicesOffset = nextOff;
      manage({ action: "list" });
    });
    if (dPager) view.append(dPager);
  } else if (currentTab === "settings") {
    const form = document.createElement("form");
    form.className = "settings-form";
    const mkField = (label, name, val) => {
      const l = document.createElement("label");
      l.textContent = label;
      const inp = document.createElement("input");
      inp.type = "number";
      inp.name = name;
      inp.value = String(val);
      inp.required = true;
      l.append(inp);
      return l;
    };
    form.append(
      mkField(t("trash_days"), "trashRetentionDays", lastData.settings.trashRetentionDays),
      mkField(t("log_days"), "securityLogRetentionDays", lastData.settings.securityLogRetentionDays || 90),
      mkField(t("default_quota"), "defaultQuotaMb", lastData.settings.defaultQuotaMb),
      mkField(t("max_projects"), "maxProjectsPerUser", lastData.settings.maxProjectsPerUser)
    );
    const saveBtn = document.createElement("button");
    saveBtn.type = "submit";
    saveBtn.textContent = t("save_settings");
    form.append(saveBtn);
    form.onsubmit = async (ev) => {
      ev.preventDefault();
      const fd = new FormData(form);
      await manage({
        action: "update_settings",
        trashRetentionDays: Number(fd.get("trashRetentionDays")),
        securityLogRetentionDays: Number(fd.get("securityLogRetentionDays")),
        defaultQuotaMb: Number(fd.get("defaultQuotaMb")),
        maxProjectsPerUser: Number(fd.get("maxProjectsPerUser"))
      });
      el("#alert").textContent = t("saved_msg");
    };

    // Allowed webhook origins per-item manager
    const whTitle = document.createElement("h2");
    whTitle.textContent = t("webhook_allow");
    const whBox = document.createElement("div");
    const curOrigins = [...(lastData.settings.webhookAllowedOrigins || [])];
    for (const orig of curOrigins) {
      const r = document.createElement("div");
      r.className = "card-row";
      const sp = document.createElement("span");
      sp.textContent = orig;
      const rm = document.createElement("button");
      rm.className = "secondary";
      rm.textContent = "×";
      rm.onclick = async () => {
        await manage({
          action: "update_settings",
          webhookAllowedOrigins: curOrigins.filter((x) => x !== orig)
        });
        el("#alert").textContent = t("saved_msg");
      };
      r.append(sp, rm);
      whBox.append(r);
    }
    const addRow = document.createElement("div");
    addRow.className = "controls";
    const origInp = document.createElement("input");
    origInp.type = "text";
    origInp.placeholder = "http://192.168.1.50:5678";
    const origHint = document.createElement("div");
    origHint.className = "alert";
    const validateOriginLocal = (raw) => {
      if (!raw) return true;
      try {
        const u = new URL(raw);
        return (u.protocol === "http:" || u.protocol === "https:") &&
          !u.username && !u.password &&
          (u.pathname === "/" || u.pathname === "") && !u.search && !u.hash;
      } catch {
        return false;
      }
    };
    origInp.oninput = () => {
      const v = origInp.value.trim();
      origHint.textContent = validateOriginLocal(v) ? "" : t("invalid_origin_hint");
    };
    const addBtn = document.createElement("button");
    addBtn.className = "secondary";
    addBtn.textContent = t("add_origin");
    addBtn.onclick = async () => {
      const v = origInp.value.trim();
      if (!v) return;
      if (!validateOriginLocal(v)) {
        origHint.textContent = t("invalid_origin_hint");
        return;
      }
      await manage({
        action: "update_settings",
        webhookAllowedOrigins: [...curOrigins, v]
      });
      el("#alert").textContent = t("saved_msg");
    };
    addRow.append(origInp, addBtn);
    whBox.append(addRow, origHint);

    const notifTitle = document.createElement("h2");
    notifTitle.textContent = t("notifications_title");
    const notifList = document.createElement("div");
    const n = lastData.notifications;
    const rows = [
      [t("ntfy_label"), n.ntfyOrigin ? n.ntfyOrigin : t("not_configured")],
      [t("fcm_label"), n.firebaseConfigured ? (n.firebaseEmail ? `${t("configured")} (${n.firebaseEmail})` : t("configured")) : t("not_configured")],
      [t("direct_label"), t("enabled")]
    ];
    for (const [k, v] of rows) {
      const r = document.createElement("div");
      r.className = "card-row";
      const s1 = document.createElement("strong"); s1.textContent = k;
      const s2 = document.createElement("span"); s2.className = "meta"; s2.textContent = v;
      r.append(s1, s2);
      notifList.append(r);
    }
    const pushTestRow = document.createElement("div");
    pushTestRow.className = "controls";
    const pushSel = document.createElement("select");
    const optAny = document.createElement("option");
    optAny.value = "";
    optAny.textContent = t("push_device_target");
    pushSel.append(optAny);
    for (const pd of (lastData.pushDevices || [])) {
      const o = document.createElement("option");
      o.value = pd.family;
      o.textContent = `${pd.login} · ${pd.provider}`;
      pushSel.append(o);
    }
    const testPushBtn = document.createElement("button");
    testPushBtn.className = "secondary";
    testPushBtn.textContent = t("test_push");
    testPushBtn.onclick = () => manage({ action: "test_push", family: pushSel.value || undefined });
    pushTestRow.append(pushSel, testPushBtn);

    // Admin password / 2FA rotation form
    const credTitle = document.createElement("h2");
    credTitle.textContent = t("admin_creds_title");
    const credForm = document.createElement("form");
    credForm.className = "settings-form";
    const mkText = (ph, name, type = "text", req = false) => {
      const inp = document.createElement("input");
      inp.type = type;
      inp.name = name;
      inp.placeholder = ph;
      inp.required = req;
      return inp;
    };
    const newSecInp = mkText(t("new_secret"), "newSecret", "text", false);
    const qrPreview = document.createElement("div");
    const genBtn = document.createElement("button");
    genBtn.type = "button";
    genBtn.className = "secondary";
    genBtn.textContent = t("generate_2fa");
    genBtn.onclick = async () => {
      const res = await manage({ action: "generate_2fa" });
      if (!res || !res.secret) return;
      newSecInp.value = res.secret;
      qrPreview.replaceChildren();
      qrPreview.className = "invite-box";
      const keyLine = document.createElement("div");
      keyLine.append(document.createTextNode(res.secret + " "), mkCopyBtn(res.secret));
      const uriLine = document.createElement("div");
      uriLine.className = "meta";
      uriLine.style.margin = "6px 0";
      uriLine.append(document.createTextNode(res.otpauth + " "), mkCopyBtn(res.otpauth));
      qrPreview.append(keyLine, uriLine);
      const svg = renderQrSvg(res.qr);
      if (svg) qrPreview.append(svg);
    };
    credForm.append(
      mkText(t("current_pw"), "currentPassword", "password", true),
      mkText(t("current_totp"), "currentCode", "text", true),
      mkText(t("new_pw"), "newPassword", "password", false),
      genBtn,
      newSecInp,
      qrPreview,
      mkText(t("new_totp"), "newCode", "text", false)
    );
    const credBtn = document.createElement("button");
    credBtn.type = "submit";
    credBtn.textContent = t("update_admin");
    credForm.append(credBtn);
    credForm.onsubmit = async (ev) => {
      ev.preventDefault();
      if (!confirm(t("confirm_op"))) return;
      const fd = new FormData(credForm);
      await manage({
        action: "change_admin_password",
        currentPassword: String(fd.get("currentPassword") || ""),
        currentCode: String(fd.get("currentCode") || ""),
        newPassword: String(fd.get("newPassword") || ""),
        newSecret: String(fd.get("newSecret") || ""),
        newCode: String(fd.get("newCode") || "")
      });
      credForm.reset();
      qrPreview.replaceChildren();
      qrPreview.className = "";
    };

    view.append(form, whTitle, whBox, notifTitle, notifList, pushTestRow, credTitle, credForm);
  } else if (currentTab === "log") {
    const filterBar = document.createElement("div");
    filterBar.className = "controls";
    const actSel = document.createElement("select");
    const optAll = document.createElement("option");
    optAll.value = "";
    optAll.textContent = t("all_actions");
    actSel.append(optAll);
    for (const aName of (lastData.logActions || [])) {
      const o = document.createElement("option");
      o.value = aName;
      o.textContent = aName;
      actSel.append(o);
    }
    actSel.value = logAction;
    actSel.onchange = () => { logAction = actSel.value; logOffset = 0; manage({ action: "list" }); };
    const errLbl = document.createElement("label");
    errLbl.className = "controls";
    const errChk = document.createElement("input");
    errChk.type = "checkbox";
    errChk.checked = logErrorsOnly;
    errChk.onchange = () => { logErrorsOnly = errChk.checked; logOffset = 0; manage({ action: "list" }); };
    errLbl.append(errChk, document.createTextNode(t("errors_only")));
    const searchInp = document.createElement("input");
    searchInp.type = "search";
    searchInp.placeholder = t("search");
    searchInp.value = logQuery;
    const goBtn = document.createElement("button");
    goBtn.className = "secondary";
    goBtn.textContent = t("refresh");
    goBtn.onclick = () => { logQuery = searchInp.value.trim(); logOffset = 0; manage({ action: "list" }); };
    filterBar.append(actSel, errLbl, searchInp, goBtn);
    view.append(filterBar);

    for (const ev of lastData.log) {
      const row = document.createElement("div");
      row.className = "card-row";
      const left = document.createElement("div");
      left.textContent = [ev.actor || "system", ev.action, ev.subject || ""].filter(Boolean).join(" · ");
      const right = document.createElement("span");
      right.className = "meta";
      right.textContent = new Date(ev.date).toLocaleString();
      row.append(left, right);
      view.append(row);
    }
    const lPager = mkPager(pg.logOffset, pg.logLimit, pg.totalLog, (nextOff) => {
      logOffset = nextOff;
      manage({ action: "list" });
    });
    if (lPager) view.append(lPager);
  }
}

el("#langSelect").value = localStorage.getItem("hina_admin_lang") || "auto";
el("#themeSelect").value = localStorage.getItem("hina_admin_theme") || "auto";
el("#langSelect").onchange = (e) => { localStorage.setItem("hina_admin_lang", e.target.value); applyI18n(); };
el("#themeSelect").onchange = (e) => { localStorage.setItem("hina_admin_theme", e.target.value); applyTheme(); };
applyTheme();
applyI18n();

async function openPanel(session) {
  token = session.token;
  scheduleSessionTimers();
  el("#loginForm").reset();
  el("#loginForm").hidden = true;
  el("#panel").hidden = false;
  el("#exit").hidden = false;
  await manage({ action: "list" });
}

el("#loginForm").onsubmit = async (ev) => {
  ev.preventDefault();
  await openPanel(await request("/login", Object.fromEntries(new FormData(ev.target))));
};

async function firstRun() {
  const response = await fetch("/setup", {cache: "no-store"});
  if (!response.ok) throw Error(t("setup_error"));
  const state = await response.json();
  if (!state.required) {
    el("#loginForm").hidden = false;
    return;
  }
  const form = el("#setupForm");
  const fields = form.elements;
  const identity = el("#setupIdentity");
  const verify = el("#setupVerify");
  const alert = el("#setupAlert");
  let challenge = "";
  form.hidden = false;
  el("#proofBox").hidden = !state.needsProof;
  fields.proof.required = state.needsProof;
  const reset = () => {
    challenge = "";
    alert.textContent = "";
    el("#setupQr").replaceChildren();
    fields.code.value = "";
    verify.disabled = verify.hidden = true;
    identity.disabled = identity.hidden = false;
  };
  el("#setupBack").onclick = reset;
  form.onsubmit = async (event) => {
    event.preventDefault();
    alert.textContent = "";
    if (fields.password.value !== fields.confirm.value) {
      alert.textContent = t("setup_mismatch");
      return;
    }
    if (new TextEncoder().encode(fields.password.value).length > 256) {
      alert.textContent = t("setup_invalid");
      return;
    }
    const step = challenge ? verify : identity;
    step.disabled = true;
    try {
      if (!challenge) {
        const enrollment = await request("/setup/start", {proof: fields.proof.value});
        el("#setupQr").replaceChildren(renderQrSvg(enrollment.qr));
        challenge = enrollment.challenge;
        identity.hidden = true;
        verify.disabled = verify.hidden = false;
        fields.code.focus();
      } else {
        const session = await request("/setup/finish", {
          login: fields.login.value, password: fields.password.value,
          challenge, code: fields.code.value
        });
        form.hidden = true;
        form.reset();
        reset();
        await openPanel(session);
      }
    } catch (error) {
      if (error.status === 404) return location.reload();
      if (error.status === 400) reset();
      alert.textContent = t(({400: "setup_invalid", 401: challenge ? "setup_wrong" : "setup_denied",
        429: "setup_busy"})[error.status] || "setup_error");
    } finally {
      if (!step.hidden) step.disabled = false;
    }
  };
}
firstRun().catch(() => { el("#alert").textContent = t("setup_error"); });

el("#invite").onclick = () => {
  const h = Number(el("#inviteHours").value) || 24;
  manage({ action: "invite", expiresHours: h });
};
el("#refresh").onclick = () => manage({ action: "list" });
el("#purge").onclick = () => { if (confirm(t("confirm_op"))) manage({ action: "purge_trash" }); };
el("#exit").onclick = async () => { try { await request("/manage", { action: "logout" }); } finally { location.reload(); } };
