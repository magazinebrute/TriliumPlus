import type { AuditEntry, Role, Session, Token, User, UserActivity } from "./db.ts";
import type { NoteStats } from "./usage.ts";

export function esc(value: unknown): string {
    return String(value ?? "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]!);
}

const STYLE = `
:root { color-scheme: light dark; --bg:#f6f7f9; --card:#fff; --ink:#1d2330; --muted:#5d6675; --line:#d9dde4; --accent:#2f6fde; --danger:#c43c3c; --ok:#24804a; }
@media (prefers-color-scheme: dark) { :root { --bg:#16181d; --card:#1f232a; --ink:#e7e9ee; --muted:#9aa3b2; --line:#343a45; --accent:#6ea0ff; --danger:#ff7b7b; --ok:#5fcf8a; } }
* { box-sizing: border-box; }
body { margin:0; font:15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background:var(--bg); color:var(--ink); }
header { display:flex; align-items:center; gap:16px; padding:12px 24px; border-bottom:1px solid var(--line); background:var(--card); }
header .brand { font-weight:650; font-size:17px; margin-right:auto; }
header a { color:var(--ink); text-decoration:none; }
header a:hover { color:var(--accent); }
main { max-width:960px; margin:32px auto; padding:0 24px; }
main.narrow { max-width:420px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:24px; margin-bottom:24px; }
h1 { font-size:22px; margin:0 0 8px; } h2 { font-size:17px; margin:0 0 12px; }
p.muted, .muted { color:var(--muted); }
label { display:block; font-weight:550; margin:14px 0 4px; }
input[type=text], input[type=email], input[type=password], select { width:100%; padding:9px 11px; border:1px solid var(--line); border-radius:7px; background:var(--bg); color:var(--ink); font:inherit; }
button, .button { display:inline-block; padding:8px 16px; border:1px solid var(--accent); border-radius:7px; background:var(--accent); color:#fff; font:inherit; font-weight:550; cursor:pointer; text-decoration:none; }
button.secondary { background:transparent; color:var(--accent); }
button.danger { background:transparent; color:var(--danger); border-color:var(--danger); }
button.small { padding:4px 10px; font-size:13px; }
form.inline { display:inline; }
.row { display:flex; gap:12px; align-items:end; flex-wrap:wrap; } .row > * { flex:1; min-width:160px; } .row > .fit { flex:0; }
.actions { margin-top:20px; display:flex; gap:12px; align-items:center; }
.notice { padding:10px 14px; border-radius:7px; margin-bottom:16px; border:1px solid; }
.notice.error { color:var(--danger); border-color:var(--danger); }
.notice.ok { color:var(--ok); border-color:var(--ok); }
table { width:100%; border-collapse:collapse; font-size:14px; }
th, td { text-align:left; padding:8px 6px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:550; }
.badge { display:inline-block; padding:1px 8px; border-radius:99px; font-size:12px; border:1px solid var(--line); color:var(--muted); }
.badge.owner, .badge.admin { color:var(--accent); border-color:var(--accent); }
.badge.disabled { color:var(--danger); border-color:var(--danger); }
.badge.running { color:var(--ok); border-color:var(--ok); }
.badge.warn { color:#b26a00; border-color:#b26a00; }
.tiles { display:grid; grid-template-columns:repeat(auto-fit, minmax(150px, 1fr)); gap:12px; margin-bottom:24px; }
.tile { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }
.tile .value { font-size:26px; font-weight:650; } .tile .label { color:var(--muted); font-size:13px; }
th a { color:inherit; text-decoration:none; } th a:hover { color:var(--accent); }
td.num, th.num { text-align:right; white-space:nowrap; }
.chart rect.bar { fill:var(--accent); } .chart text { fill:var(--muted); font-size:11px; } .chart line { stroke:var(--line); }
code.link { display:block; word-break:break-all; padding:10px; background:var(--bg); border:1px solid var(--line); border-radius:7px; font-size:13px; }
details summary { cursor:pointer; color:var(--accent); }
`;

export interface PageUser { user: User; csrf: string }

/** The first user's role is stored as "owner"; people see it as the main administrator. */
export function roleLabel(role: Role): string {
    return role === "owner" ? "administrator (owner)" : role === "admin" ? "administrator" : "member";
}

export function layout(title: string, body: string, options: { me?: PageUser; narrow?: boolean } = {}): string {
    const { me } = options;
    const nav = me ? `
        <a href="/">My notes</a>
        <a href="/plus/account">Account</a>
        ${me.user.role !== "member" ? `<a href="/plus/admin">Admin</a>` : ""}
        <form class="inline" method="post" action="/plus/logout"><input type="hidden" name="_csrf" value="${esc(me.csrf)}"><button class="small secondary" type="submit">Sign out</button></form>` : "";
    return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)} · TriliumPlus</title><meta name="referrer" content="no-referrer"><style>${STYLE}</style></head>
<body><header><span class="brand">TriliumPlus</span>${nav}</header>
<main class="${options.narrow ? "narrow" : ""}">${body}</main></body></html>`;
}

export function notice(message: string | undefined, kind: "error" | "ok" = "error"): string {
    return message ? `<div class="notice ${kind}" role="${kind === "error" ? "alert" : "status"}">${esc(message)}</div>` : "";
}

const csrfField = (csrf: string) => `<input type="hidden" name="_csrf" value="${esc(csrf)}">`;

export function setupPage(csrf: string, error?: string, values: { email?: string; name?: string } = {}): string {
    return layout("Set up", `<div class="card">
        <h1>Set up TriliumPlus</h1>
        <p class="muted">You're the first user, so this account becomes the administrator. It manages users and settings; everyone else joins by invite.</p>
        ${notice(error)}
        <form method="post" action="/plus/setup">${csrfField(csrf)}
            <label for="name">Your name</label><input id="name" name="name" type="text" required maxlength="100" value="${esc(values.name)}" autocomplete="name">
            <label for="email">Email</label><input id="email" name="email" type="email" required maxlength="254" value="${esc(values.email)}" autocomplete="username">
            <label for="password">Password</label><input id="password" name="password" type="password" required minlength="12" autocomplete="new-password">
            <label for="confirm">Confirm password</label><input id="confirm" name="confirm" type="password" required minlength="12" autocomplete="new-password">
            <div class="actions"><button type="submit">Create administrator account</button></div>
        </form></div>`, { narrow: true });
}

export function loginPage(csrf: string, next: string, error?: string, email?: string, info?: string): string {
    return layout("Sign in", `<div class="card">
        <h1>Sign in</h1>
        ${notice(error)}${notice(info, "ok")}
        <form method="post" action="/plus/login">${csrfField(csrf)}<input type="hidden" name="next" value="${esc(next)}">
            <label for="email">Email</label><input id="email" name="email" type="email" required autofocus value="${esc(email)}" autocomplete="username">
            <label for="password">Password</label><input id="password" name="password" type="password" required autocomplete="current-password">
            <div class="actions"><button type="submit">Sign in</button></div>
        </form>
        <p class="muted" style="margin-top:20px">Forgot your password? Ask an administrator in your organization for a reset link.</p></div>`, { narrow: true });
}

export function acceptPage(kind: "invite" | "reset", token: string, csrf: string, email: string, error?: string, name?: string): string {
    const invite = kind === "invite";
    return layout(invite ? "Join" : "Reset password", `<div class="card">
        <h1>${invite ? "Join TriliumPlus" : "Choose a new password"}</h1>
        <p class="muted">${invite ? "You were invited as" : "Resetting the password for"} <strong>${esc(email)}</strong>.</p>
        ${notice(error)}
        <form method="post" action="/plus/${invite ? "invite" : "reset"}/${esc(token)}">${csrfField(csrf)}
            ${invite ? `<label for="name">Your name</label><input id="name" name="name" type="text" required maxlength="100" value="${esc(name)}" autocomplete="name">` : ""}
            <input type="email" name="email" value="${esc(email)}" autocomplete="username" hidden>
            <label for="password">${invite ? "Password" : "New password"}</label><input id="password" name="password" type="password" required minlength="12" autocomplete="new-password">
            <label for="confirm">Confirm password</label><input id="confirm" name="confirm" type="password" required minlength="12" autocomplete="new-password">
            <div class="actions"><button type="submit">${invite ? "Create my account" : "Save new password"}</button></div>
        </form></div>`, { narrow: true });
}

export function messagePage(title: string, message: string, me?: PageUser): string {
    return layout(title, `<div class="card"><h1>${esc(title)}</h1><p>${esc(message)}</p><div class="actions"><a class="button" href="/">Continue</a></div></div>`, { me, narrow: true });
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** Whole days since a time: 0 for today. */
export function daysSince(ms: number | null, now = Date.now()): number | null {
    return ms ? Math.max(0, Math.floor((now - ms) / DAY_MS)) : null;
}

export function daysAgo(ms: number | null, now = Date.now()): string {
    const days = daysSince(ms, now);
    if (days === null) return "never";
    if (days === 0) return "today";
    return days === 1 ? "1 day ago" : `${days} days ago`;
}

export function formatBytes(bytes: number): string {
    if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
    if (bytes < 1024 ** 3) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
    return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
}

const when = (ms: number | null) => ms ? new Date(ms).toISOString().replace("T", " ").slice(0, 16) + " UTC" : "never";

export function accountPage(me: PageUser, sessions: Session[], currentHash: string, flash?: { error?: string; ok?: string }): string {
    const rows = sessions.map((s) => `<tr><td>${esc(s.user_agent ?? "Unknown browser")}${s.id_hash === currentHash ? ` <span class="badge running">this browser</span>` : ""}</td><td>${esc(s.ip ?? "")}</td><td>${when(s.last_seen_at)}</td></tr>`).join("");
    return layout("Account", `
        ${notice(flash?.error)}${notice(flash?.ok, "ok")}
        <div class="card"><h1>${esc(me.user.name)}</h1><p class="muted">${esc(me.user.email)} · <span class="badge ${esc(me.user.role)}">${esc(roleLabel(me.user.role))}</span></p></div>
        <div class="card"><h2>Change password</h2>
            <form method="post" action="/plus/account/password">${csrfField(me.csrf)}
                <input type="email" name="email" value="${esc(me.user.email)}" autocomplete="username" hidden>
                <label for="current">Current password</label><input id="current" name="current" type="password" required autocomplete="current-password">
                <div class="row"><div><label for="password">New password</label><input id="password" name="password" type="password" required minlength="12" autocomplete="new-password"></div>
                <div><label for="confirm">Confirm new password</label><input id="confirm" name="confirm" type="password" required minlength="12" autocomplete="new-password"></div></div>
                <div class="actions"><button type="submit">Change password</button><span class="muted">Signs you out on your other browsers.</span></div>
            </form></div>
        <div class="card"><h2>Where you're signed in</h2>
            <table><thead><tr><th>Browser</th><th>IP address</th><th>Last active</th></tr></thead><tbody>${rows}</tbody></table>
            <form method="post" action="/plus/account/sign-out-others" class="actions">${csrfField(me.csrf)}<button class="secondary" type="submit">Sign out everywhere else</button></form>
        </div>`, { me });
}

export interface AdminView {
    me: PageUser;
    users: User[];
    invites: Token[];
    running: Map<number, { lastActivity: number }>;
    /** 0 means no limit. */
    maxUsers: number;
    flash?: { error?: string; ok?: string; link?: string; linkLabel?: string };
}

function roleOptions(selected: Role, allowAdmin: boolean): string {
    const roles: Role[] = allowAdmin ? ["member", "admin"] : ["member"];
    return roles.map((role) => `<option value="${role}"${role === selected ? " selected" : ""}>${roleLabel(role)}</option>`).join("");
}

export function adminPage(view: AdminView): string {
    const { me, users, invites, running, maxUsers, flash } = view;
    const taken = users.length + invites.length;
    const limitLine = maxUsers > 0 ? `${taken} of ${maxUsers} seats used, counting pending invites.` : `${taken} seats used; no user limit is set.`;
    const isOwner = me.user.role === "owner";
    const userRows = users.map((u) => {
        const instance = running.get(u.id);
        const manageable = u.id !== me.user.id && u.role !== "owner" && (isOwner || u.role === "member");
        const form = (action: string, label: string, cls = "secondary small") =>
            `<form class="inline" method="post" action="/plus/admin/users/${u.id}/${action}">${csrfField(me.csrf)}<button class="${cls}" type="submit">${label}</button></form>`;
        const actions = manageable ? [
            u.status === "active" ? form("disable", "Disable", "danger small") : form("enable", "Enable"),
            form("reset-password", "Reset password"),
            isOwner ? `<form class="inline" method="post" action="/plus/admin/users/${u.id}/role">${csrfField(me.csrf)}<select name="role" aria-label="Role for ${esc(u.email)}" style="width:auto;padding:3px 6px">${roleOptions(u.role, true)}</select> <button class="secondary small" type="submit">Set role</button></form>` : "",
            `<details style="display:inline-block"><summary>Delete</summary><form method="post" action="/plus/admin/users/${u.id}/delete" style="margin-top:8px">${csrfField(me.csrf)}<label for="confirm-${u.id}" style="font-weight:400">Type <strong>${esc(u.email)}</strong> to confirm</label><input id="confirm-${u.id}" name="confirm" type="text" autocomplete="off"><button class="danger small" type="submit" style="margin-top:6px">Delete user</button></form></details>`
        ].join(" ") : `<span class="muted">${u.id === me.user.id ? "You" : ""}</span>`;
        return `<tr><td><strong>${esc(u.name)}</strong><br><span class="muted">${esc(u.email)}</span></td>
            <td><span class="badge ${esc(u.role)}">${esc(roleLabel(u.role))}</span>${u.status === "disabled" ? ` <span class="badge disabled">disabled</span>` : ""}${instance ? ` <span class="badge running" title="Notes running since last activity ${when(instance.lastActivity)}">notes running</span>` : ""}</td>
            <td>${daysAgo(u.last_login_at)}<br><span class="muted">${u.last_login_at ? when(u.last_login_at) : ""}</span></td><td>${actions}</td></tr>`;
    }).join("");
    const inviteRows = invites.map((t) => `<tr><td>${esc(t.email)}</td><td><span class="badge ${esc(t.role)}">${esc(roleLabel(t.role))}</span></td><td>${when(t.expires_at)}</td>
        <td><form class="inline" method="post" action="/plus/admin/invites/${esc(t.id_hash)}/revoke">${csrfField(me.csrf)}<button class="secondary small" type="submit">Revoke</button></form></td></tr>`).join("");
    const linkBox = flash?.link ? `<div class="card"><h2>${esc(flash.linkLabel ?? "Link")}</h2><p class="muted">Send this link to the person. It works once. Email delivery is added with the email server settings.</p><code class="link">${esc(flash.link)}</code></div>` : "";

    return layout("Admin", `
        ${notice(flash?.error)}${notice(flash?.ok, "ok")}${linkBox}
        <div class="card"><h2>Invite someone</h2><p class="muted">${esc(limitLine)}</p>
            <form method="post" action="/plus/admin/invites" class="row">${csrfField(me.csrf)}
                <div><label for="invite-email">Email</label><input id="invite-email" name="email" type="email" required maxlength="254"></div>
                <div class="fit"><label for="invite-role">Role</label><select id="invite-role" name="role">${roleOptions("member", isOwner)}</select></div>
                <div class="fit"><button type="submit">Create invite</button></div>
            </form>
            ${invites.length ? `<h2 style="margin-top:24px">Pending invites</h2><table><thead><tr><th>Email</th><th>Role</th><th>Expires</th><th></th></tr></thead><tbody>${inviteRows}</tbody></table>` : ""}
        </div>
        <div class="card"><h2>Users (${users.length})</h2><p class="muted">${running.size} with notes running now.</p>
            <table><thead><tr><th>User</th><th>Role</th><th>Last sign-in</th><th>Actions</th></tr></thead><tbody>${userRows}</tbody></table></div>
        <p><a href="/plus/admin/insights">Usage insights</a> · <a href="/plus/admin/log">Sign-in and admin log</a></p>`, { me });
}

export function auditPage(me: PageUser, entries: AuditEntry[]): string {
    const rows = entries.map((e) => `<tr><td>${when(e.at)}</td><td>${esc(e.action)}</td><td>${esc(e.actor_email ?? "")}</td><td>${esc(e.target_email ?? "")}</td><td>${esc(e.ip ?? "")}</td><td>${esc(e.detail ?? "")}</td></tr>`).join("");
    return layout("Log", `<div class="card"><h1>Sign-in and admin log</h1><p class="muted">Newest first, kept 90 days.</p>
        <table><thead><tr><th>When</th><th>Event</th><th>By</th><th>User</th><th>IP</th><th>Detail</th></tr></thead><tbody>${rows}</tbody></table></div>`, { me });
}

export interface InsightRow {
    user: User;
    activity: UserActivity | undefined;
    stats: NoteStats;
    running: boolean;
}

export type InsightSort = "name" | "last-sign-in" | "last-active" | "active-days" | "sign-ins" | "notes" | "storage";

export const INSIGHT_SORTS: Record<InsightSort, (a: InsightRow, b: InsightRow) => number> = {
    "name": (a, b) => a.user.name.localeCompare(b.user.name),
    "last-sign-in": (a, b) => (b.user.last_login_at ?? 0) - (a.user.last_login_at ?? 0),
    "last-active": (a, b) => (b.user.last_active_at ?? 0) - (a.user.last_active_at ?? 0),
    "active-days": (a, b) => (b.activity?.active_days_30 ?? 0) - (a.activity?.active_days_30 ?? 0),
    "sign-ins": (a, b) => (b.activity?.sign_ins_30 ?? 0) - (a.activity?.sign_ins_30 ?? 0),
    "notes": (a, b) => (b.stats.notes ?? 0) - (a.stats.notes ?? 0),
    "storage": (a, b) => b.stats.bytes - a.stats.bytes
};

/** Users idle this many days or more are flagged on the insights page. */
export const INACTIVE_DAYS = 30;

function activityChart(days: { day: string; users: number }[], totalUsers: number): string {
    const width = 720, height = 140, left = 28, bottom = 20, top = 8;
    const max = Math.max(1, totalUsers, ...days.map((d) => d.users));
    const step = (width - left) / days.length;
    const y = (v: number) => top + (height - top - bottom) * (1 - v / max);
    const bars = days.map((d, i) => {
        const x = left + i * step + 1;
        const h = height - bottom - y(d.users);
        return `<rect class="bar" x="${x.toFixed(1)}" y="${y(d.users).toFixed(1)}" width="${(step - 2).toFixed(1)}" height="${Math.max(0, h).toFixed(1)}" rx="2"><title>${esc(d.day)}: ${d.users} active</title></rect>`;
    }).join("");
    const first = days[0]?.day ?? "", last = days.at(-1)?.day ?? "";
    return `<svg class="chart" viewBox="0 0 ${width} ${height}" width="100%" role="img" aria-label="Active users per day, last ${days.length} days">
        <line x1="${left}" x2="${width}" y1="${height - bottom}" y2="${height - bottom}"/>
        <text x="${left - 6}" y="${y(max) + 4}" text-anchor="end">${max}</text><text x="${left - 6}" y="${height - bottom + 4}" text-anchor="end">0</text>
        ${bars}
        <text x="${left}" y="${height - 4}">${esc(first)}</text><text x="${width}" y="${height - 4}" text-anchor="end">${esc(last)}</text></svg>`;
}

export function insightsPage(me: PageUser, rows: InsightRow[], sort: InsightSort, daily: { day: string; users: number }[], maxUsers: number, now = Date.now()): string {
    const active = rows.filter((r) => r.user.status === "active");
    const recently = (ms: number | null, days: number) => ms !== null && now - ms < days * DAY_MS;
    const tiles: [string, string][] = [
        [String(active.length), `active accounts${maxUsers > 0 ? ` of ${maxUsers} allowed` : ""}`],
        [String(active.filter((r) => recently(r.user.last_active_at, 1)).length), "used notes today"],
        [String(active.filter((r) => recently(r.user.last_active_at, 7)).length), "used notes in 7 days"],
        [String(active.filter((r) => r.user.last_login_at !== null && !recently(r.user.last_active_at ?? r.user.last_login_at, INACTIVE_DAYS)).length), `inactive ${INACTIVE_DAYS}+ days`],
        [String(active.filter((r) => r.user.last_login_at === null).length), "never signed in"],
        [String(rows.reduce((sum, r) => sum + (r.stats.notes ?? 0), 0)), "notes in total"],
        [formatBytes(rows.reduce((sum, r) => sum + r.stats.bytes, 0)), "storage used"],
        [String(rows.filter((r) => r.running).length), "notes running now"]
    ];
    const head = (key: InsightSort, label: string, num = false) =>
        `<th${num ? ' class="num"' : ""}><a href="/plus/admin/insights?sort=${key}"${key === sort ? ' aria-sort="descending"' : ""}>${esc(label)}${key === sort ? " ▾" : ""}</a></th>`;
    const body = [...rows].sort(INSIGHT_SORTS[sort]).map((r) => {
        const idle = daysSince(r.user.last_active_at ?? r.user.last_login_at, now);
        const flag = r.user.status === "disabled" ? ` <span class="badge disabled">disabled</span>`
            : r.user.last_login_at === null ? ` <span class="badge warn">never signed in</span>`
            : idle !== null && idle >= INACTIVE_DAYS ? ` <span class="badge warn">inactive</span>` : "";
        return `<tr><td><strong>${esc(r.user.name)}</strong>${flag}<br><span class="muted">${esc(r.user.email)} · ${esc(roleLabel(r.user.role))}</span></td>
            <td>${daysAgo(r.user.last_login_at, now)}<br><span class="muted">${r.user.last_login_at ? when(r.user.last_login_at) : ""}</span></td>
            <td>${daysAgo(r.user.last_active_at, now)}${r.running ? ` <span class="badge running">running</span>` : ""}</td>
            <td class="num">${r.activity?.active_days_30 ?? 0}</td>
            <td class="num">${r.activity?.sign_ins_30 ?? 0}${r.activity?.failed_sign_ins_30 ? `<br><span class="muted">${r.activity.failed_sign_ins_30} failed</span>` : ""}</td>
            <td class="num">${r.stats.notes ?? "–"}<br><span class="muted">${r.stats.lastEditAt ? `edited ${daysAgo(r.stats.lastEditAt, now)}` : ""}</span></td>
            <td class="num">${r.stats.bytes ? formatBytes(r.stats.bytes) : "–"}</td></tr>`;
    }).join("");
    return layout("Insights", `
        <h1>Usage insights</h1><p class="muted">Activity counts cover the last 30 days. Note counts and storage refresh every 5 minutes.</p>
        <div class="tiles">${tiles.map(([value, label]) => `<div class="tile"><div class="value">${esc(value)}</div><div class="label">${esc(label)}</div></div>`).join("")}</div>
        <div class="card"><h2>People using their notes each day</h2>${activityChart(daily, active.length)}</div>
        <div class="card"><h2>Per user</h2>
            <table><thead><tr>${head("name", "User")}${head("last-sign-in", "Last sign-in")}${head("last-active", "Last used notes")}${head("active-days", "Days active (30)", true)}${head("sign-ins", "Sign-ins (30)", true)}${head("notes", "Notes", true)}${head("storage", "Storage", true)}</tr></thead>
            <tbody>${body}</tbody></table>
            <p class="actions"><a class="button" href="/plus/admin/insights.csv">Download as CSV</a><a href="/plus/admin">Back to admin</a></p></div>`, { me });
}

function csvCell(value: unknown): string {
    let text = String(value ?? "");
    // Keep spreadsheet apps from running a cell as a formula.
    if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
    return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export function insightsCsv(rows: InsightRow[], now = Date.now()): string {
    const iso = (ms: number | null) => ms ? new Date(ms).toISOString() : "";
    const header = ["name", "email", "role", "status", "created", "last_sign_in", "days_since_sign_in", "last_active", "days_since_active", "active_days_30", "requests_30", "sign_ins_30", "failed_sign_ins_30", "notes", "last_note_edit", "storage_bytes"];
    const lines = rows.map((r) => [
        r.user.name, r.user.email, r.user.role, r.user.status, iso(r.user.created_at), iso(r.user.last_login_at), daysSince(r.user.last_login_at, now) ?? "",
        iso(r.user.last_active_at), daysSince(r.user.last_active_at, now) ?? "", r.activity?.active_days_30 ?? 0, r.activity?.requests_30 ?? 0,
        r.activity?.sign_ins_30 ?? 0, r.activity?.failed_sign_ins_30 ?? 0, r.stats.notes ?? "", iso(r.stats.lastEditAt), r.stats.bytes
    ].map(csvCell).join(","));
    return [header.join(","), ...lines].join("\r\n") + "\r\n";
}
