const I18N = {
  en: {
    subtitle: "Administration",
    theme_auto: "System theme",
    theme_light: "Light",
    theme_dark: "Dark",
    sign_in: "Sign in",
    sign_out: "Sign out",
    new_invite: "New invitation (24 h)",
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
    revoke_all: "Revoke sessions",
    set_quota: "Quota (MB)",
    disconnect: "Revoke",
    save_settings: "Save settings",
    trash_days: "Trash retention (days)",
    default_quota: "Default user storage quota (MB)",
    max_projects: "Max projects per user",
    notifications_title: "Push transports",
    ntfy_label: "UnifiedPush / ntfy",
    fcm_label: "Firebase Cloud Messaging",
    direct_label: "Direct long-poll",
    configured: "Configured",
    not_configured: "Not configured",
    enabled: "Enabled",
    disabled: "Disabled",
    copy_invite: "One-time invitation code (auto-clears in 60s):",
    purged_msg: "Expired trash items purged:",
    saved_msg: "Settings saved",
    confirm_op: "Confirm action?",
    never_expires: "no expiration",
    reset_2fa: "Reset 2FA",
    copy_recovery: "One-time recovery code (auto-clears in 60s):",
    webhook_allow: "Allowed LAN webhook origins (comma-separated)",
    prev_page: "Prev",
    next_page: "Next"
  },
  ru: {
    subtitle: "Администрирование",
    theme_auto: "Системная тема",
    theme_light: "Светлая",
    theme_dark: "Тёмная",
    sign_in: "Войти",
    sign_out: "Выйти",
    new_invite: "Новое приглашение (24 ч)",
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
    revoke_all: "Сбросить сессии",
    set_quota: "Квота (МБ)",
    disconnect: "Отозвать",
    save_settings: "Сохранить настройки",
    trash_days: "Хранение корзины (дней)",
    default_quota: "Квота хранилища по умолчанию (МБ)",
    max_projects: "Макс. проектов на пользователя",
    notifications_title: "Транспорты уведомлений",
    ntfy_label: "UnifiedPush / ntfy",
    fcm_label: "Firebase Cloud Messaging",
    direct_label: "Прямое соединение",
    configured: "Настроен",
    not_configured: "Не настроен",
    enabled: "Включён",
    disabled: "Отключён",
    copy_invite: "Одноразовый код приглашения (скроется через 60 сек):",
    purged_msg: "Удалено просроченных записей из корзины:",
    saved_msg: "Настройки сохранены",
    confirm_op: "Подтвердить действие?",
    never_expires: "без срока",
    reset_2fa: "Сбросить 2FA",
    copy_recovery: "Одноразовый код восстановления (скроется через 60 сек):",
    webhook_allow: "Разрешённые локальные адреса вебхуков (через запятую)",
    prev_page: "Назад",
    next_page: "Далее"
  }
};

const el = (s) => document.querySelector(s);
let token = null;
let lastData = null;
let currentTab = "status";
let usersOffset = 0;
let logOffset = 0;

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

async function request(path, body) {
  el("#alert").textContent = "";
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const response = await fetch(path, { method: "POST", headers, body: JSON.stringify(body) });
  if (response.status === 401 && token) location.reload();
  if (!response.ok) {
    let detail = "";
    try { const j = await response.json(); detail = j.code ? " · " + j.code : ""; } catch {}
    throw Error("HTTP " + response.status + detail);
  }
  return response.json();
}

window.onunhandledrejection = (ev) => { el("#alert").textContent = ev.reason.message || String(ev.reason); };

async function manage(payload) {
  const res = await request("/manage", payload);
  if (res.invite) {
    clearTimeout(window._invTimer);
    const box = el("#inviteOut");
    box.hidden = false;
    box.textContent = t("copy_invite") + " " + res.invite;
    window._invTimer = setTimeout(() => { box.hidden = true; box.textContent = ""; }, 60000);
    return;
  }
  if (res.recoveryCode) {
    clearTimeout(window._invTimer);
    const box = el("#inviteOut");
    box.hidden = false;
    box.textContent = t("copy_recovery") + " " + res.recoveryCode;
    window._invTimer = setTimeout(() => { box.hidden = true; box.textContent = ""; }, 60000);
    return;
  }
  if (typeof res.purged === "number") {
    el("#alert").textContent = t("purged_msg") + " " + res.purged;
    await manage({ action: "list" });
    return;
  }
  lastData = res;
  renderPanel();
}

function renderPanel() {
  const tabsEl = el("#tabs");
  tabsEl.replaceChildren();
  const defs = [
    ["status", t("tab_status")],
    ["users", t("tab_users") + " (" + lastData.users.length + ")"],
    ["devices", t("tab_devices") + " (" + lastData.devices.length + ")"],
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
    const idLine = document.createElement("p");
    idLine.className = "meta";
    idLine.textContent = t("server_id") + ": " + s.serverId;
    view.append(grid, idLine);
  } else if (currentTab === "users") {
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
      revokeBtn.className = "danger";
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
        if (confirm(t("confirm_op"))) manage({ action: "reset_user_2fa", id: u.id, usersOffset, logOffset });
      };
      actions.append(quotaBtn, resetBtn, toggleBtn, revokeBtn);
      row.append(info, actions);
      view.append(row);
    }
    const pg = lastData.pagination || { usersOffset: 0, usersLimit: 50, totalUsers: lastData.users.length };
    if (pg.totalUsers > pg.usersLimit) {
      const nav = document.createElement("div");
      nav.className = "controls";
      const prev = document.createElement("button"); prev.className = "secondary"; prev.textContent = t("prev_page"); prev.disabled = pg.usersOffset <= 0;
      prev.onclick = () => { usersOffset = Math.max(0, pg.usersOffset - pg.usersLimit); manage({ action: "list", usersOffset, logOffset }); };
      const next = document.createElement("button"); next.className = "secondary"; next.textContent = t("next_page"); next.disabled = pg.usersOffset + pg.usersLimit >= pg.totalUsers;
      next.onclick = () => { usersOffset = pg.usersOffset + pg.usersLimit; manage({ action: "list", usersOffset, logOffset }); };
      nav.append(prev, next);
      view.append(nav);
    }
  } else if (currentTab === "devices") {
    for (const d of lastData.devices) {
      const row = document.createElement("div");
      row.className = "card-row";
      const info = document.createElement("div");
      const main = document.createElement("strong");
      main.textContent = [d.login, d.label || d.kind, d.kind.toUpperCase()].join(" · ");
      const meta = document.createElement("div");
      meta.className = "meta";
      const perms = Array.isArray(d.permissions) && d.permissions.length ? d.permissions.join(", ") : (d.write ? "read/write" : "read-only");
      const lastUsed = d.lastUsedAt ? " · used " + new Date(d.lastUsedAt).toLocaleString() : "";
      const exp = d.expires ? "exp " + new Date(d.expires).toLocaleString() : t("never_expires");
      meta.textContent = `${perms} · ${exp}${lastUsed}`;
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
      mkField(t("default_quota"), "defaultQuotaMb", lastData.settings.defaultQuotaMb),
      mkField(t("max_projects"), "maxProjectsPerUser", lastData.settings.maxProjectsPerUser)
    );
    const whLabel = document.createElement("label");
    whLabel.textContent = t("webhook_allow");
    const whInp = document.createElement("input");
    whInp.type = "text";
    whInp.name = "webhookAllowedOrigins";
    whInp.placeholder = "http://192.168.1.50:5678";
    whInp.value = (lastData.settings.webhookAllowedOrigins || []).join(", ");
    whLabel.append(whInp);
    form.append(whLabel);
    const saveBtn = document.createElement("button");
    saveBtn.type = "submit";
    saveBtn.textContent = t("save_settings");
    form.append(saveBtn);
    form.onsubmit = async (ev) => {
      ev.preventDefault();
      const fd = new FormData(form);
      const origins = String(fd.get("webhookAllowedOrigins") || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      await manage({
        action: "update_settings",
        trashRetentionDays: Number(fd.get("trashRetentionDays")),
        defaultQuotaMb: Number(fd.get("defaultQuotaMb")),
        maxProjectsPerUser: Number(fd.get("maxProjectsPerUser")),
        webhookAllowedOrigins: origins,
        usersOffset,
        logOffset
      });
      el("#alert").textContent = t("saved_msg");
    };

    const notifTitle = document.createElement("h2");
    notifTitle.textContent = t("notifications_title");
    const notifList = document.createElement("div");
    const n = lastData.notifications;
    const rows = [
      [t("ntfy_label"), n.ntfyOrigin ? n.ntfyOrigin : t("not_configured")],
      [t("fcm_label"), n.firebaseConfigured ? t("configured") : t("not_configured")],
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
    view.append(form, notifTitle, notifList);
  } else if (currentTab === "log") {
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
    const lpg = lastData.pagination || { logOffset: 0, logLimit: 50, totalLog: lastData.log.length };
    if (lpg.totalLog > lpg.logLimit) {
      const nav = document.createElement("div");
      nav.className = "controls";
      const prev = document.createElement("button"); prev.className = "secondary"; prev.textContent = t("prev_page"); prev.disabled = lpg.logOffset <= 0;
      prev.onclick = () => { logOffset = Math.max(0, lpg.logOffset - lpg.logLimit); manage({ action: "list", usersOffset, logOffset }); };
      const next = document.createElement("button"); next.className = "secondary"; next.textContent = t("next_page"); next.disabled = lpg.logOffset + lpg.logLimit >= lpg.totalLog;
      next.onclick = () => { logOffset = lpg.logOffset + lpg.logLimit; manage({ action: "list", usersOffset, logOffset }); };
      nav.append(prev, next);
      view.append(nav);
    }
  }
}

el("#langSelect").value = localStorage.getItem("hina_admin_lang") || "auto";
el("#themeSelect").value = localStorage.getItem("hina_admin_theme") || "auto";
el("#langSelect").onchange = (e) => { localStorage.setItem("hina_admin_lang", e.target.value); applyI18n(); };
el("#themeSelect").onchange = (e) => { localStorage.setItem("hina_admin_theme", e.target.value); applyTheme(); };
applyTheme();
applyI18n();

el("#loginForm").onsubmit = async (ev) => {
  ev.preventDefault();
  const data = Object.fromEntries(new FormData(el("#loginForm")));
  token = (await request("/login", data)).token;
  setTimeout(() => location.reload(), 900000);
  el("#loginForm").reset();
  el("#loginForm").hidden = true;
  el("#panel").hidden = false;
  el("#exit").hidden = false;
  await manage({ action: "list" });
};

el("#invite").onclick = () => manage({ action: "invite" });
el("#refresh").onclick = () => manage({ action: "list" });
el("#purge").onclick = () => { if (confirm(t("confirm_op"))) manage({ action: "purge_trash" }); };
el("#exit").onclick = async () => { try { await request("/manage", { action: "logout" }); } finally { location.reload(); } };
