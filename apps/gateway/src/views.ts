import type { AuditEntry, Role, Session, Token, User, UserActivity } from "./db.ts";
import type { SmtpField, SmtpSettings } from "./mailer.ts";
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
fieldset { border:1px solid var(--line); border-radius:8px; padding:12px 16px; margin:16px 0 0; }
legend { font-weight:600; padding:0 6px; }
label.check { display:flex; gap:8px; align-items:center; font-weight:400; }
input.code { font-size:22px; letter-spacing:4px; max-width:220px; font-variant-numeric:tabular-nums; }
.codes { display:grid; grid-template-columns:repeat(2, 1fr); gap:6px 24px; font:16px/1.6 ui-monospace, SFMono-Regular, Menlo, monospace; padding:12px 16px; background:var(--bg); border:1px dashed var(--line); border-radius:8px; }
.split { display:grid; grid-template-columns:repeat(auto-fit, minmax(300px, 1fr)); gap:24px; }
.qr { display:flex; gap:20px; align-items:center; flex-wrap:wrap; }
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

export function accountPage(me: PageUser, sessions: Session[], currentHash: string, mfa: MfaSummary, flash?: { error?: string; ok?: string }): string {
    const rows = sessions.map((s) => `<tr><td>${esc(s.user_agent ?? "Unknown browser")}${s.id_hash === currentHash ? ` <span class="badge running">this browser</span>` : ""}</td><td>${esc(s.ip ?? "")}</td><td>${when(s.last_seen_at)}</td></tr>`).join("");
    return layout("Account", `
        ${notice(flash?.error)}${notice(flash?.ok, "ok")}
        <div class="card"><h1>${esc(me.user.name)}</h1><p class="muted">${esc(me.user.email)} · <span class="badge ${esc(me.user.role)}">${esc(roleLabel(me.user.role))}</span></p></div>
        ${accountMfaSection(me, mfa)}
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
    mfa: Map<number, { totp: boolean; email: boolean }>;
    /** 0 means no limit. */
    maxUsers: number;
    flash?: { error?: string; ok?: string; link?: string; linkLabel?: string; emailed?: boolean };
}

function roleOptions(selected: Role, allowAdmin: boolean): string {
    const roles: Role[] = allowAdmin ? ["member", "admin"] : ["member"];
    return roles.map((role) => `<option value="${role}"${role === selected ? " selected" : ""}>${roleLabel(role)}</option>`).join("");
}

function twoFactorBadge(m: { totp: boolean; email: boolean } | undefined): string {
    const methods = [m?.totp ? "app" : "", m?.email ? "email" : ""].filter(Boolean);
    return methods.length ? ` <span class="badge" title="Two-step sign-in">2FA: ${methods.join(", ")}</span>` : ` <span class="badge warn">no 2FA</span>`;
}

export function adminPage(view: AdminView): string {
    const { me, users, invites, running, mfa, maxUsers, flash } = view;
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
            mfa.get(u.id)?.totp || mfa.get(u.id)?.email ? form("reset-2fa", "Reset 2FA") : "",
            isOwner ? `<form class="inline" method="post" action="/plus/admin/users/${u.id}/role">${csrfField(me.csrf)}<select name="role" aria-label="Role for ${esc(u.email)}" style="width:auto;padding:3px 6px">${roleOptions(u.role, true)}</select> <button class="secondary small" type="submit">Set role</button></form>` : "",
            `<details style="display:inline-block"><summary>Delete</summary><form method="post" action="/plus/admin/users/${u.id}/delete" style="margin-top:8px">${csrfField(me.csrf)}<label for="confirm-${u.id}" style="font-weight:400">Type <strong>${esc(u.email)}</strong> to confirm</label><input id="confirm-${u.id}" name="confirm" type="text" autocomplete="off"><button class="danger small" type="submit" style="margin-top:6px">Delete user</button></form></details>`
        ].join(" ") : `<span class="muted">${u.id === me.user.id ? "You" : ""}</span>`;
        return `<tr><td><strong>${esc(u.name)}</strong><br><span class="muted">${esc(u.email)}</span></td>
            <td><span class="badge ${esc(u.role)}">${esc(roleLabel(u.role))}</span>${u.status === "disabled" ? ` <span class="badge disabled">disabled</span>` : ""}${twoFactorBadge(mfa.get(u.id))}${instance ? ` <span class="badge running" title="Notes running since last activity ${when(instance.lastActivity)}">notes running</span>` : ""}</td>
            <td>${daysAgo(u.last_login_at)}<br><span class="muted">${u.last_login_at ? when(u.last_login_at) : ""}</span></td><td>${actions}</td></tr>`;
    }).join("");
    const inviteRows = invites.map((t) => `<tr><td>${esc(t.email)}</td><td><span class="badge ${esc(t.role)}">${esc(roleLabel(t.role))}</span></td><td>${when(t.expires_at)}</td>
        <td><form class="inline" method="post" action="/plus/admin/invites/${esc(t.id_hash)}/revoke">${csrfField(me.csrf)}<button class="secondary small" type="submit">Revoke</button></form></td></tr>`).join("");
    const linkBox = flash?.link ? `<div class="card"><h2>${esc(flash.linkLabel ?? "Link")}</h2><p class="muted">${flash.emailed ? "We emailed this link. You can also send it yourself." : "Send this link to the person; email isn't set up, so it wasn't sent."} It works once.</p><code class="link">${esc(flash.link)}</code></div>` : "";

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
        <p><a href="/plus/admin/insights">Usage insights</a> · <a href="/plus/admin/log">Sign-in and admin log</a>${isOwner ? ` · <a href="/plus/admin/settings">Settings: two-step sign-in and email server</a>` : ""}</p>`, { me });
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

// Second factor

export type MfaPolicy = "all" | "admins" | "optional";

export const POLICY_LABELS: Record<MfaPolicy, string> = {
    all: "Required for everyone",
    admins: "Required for administrators only",
    optional: "Optional"
};

export interface ChallengeView {
    csrf: string;
    email: string;
    next: string;
    hasTotp: boolean;
    hasEmail: boolean;
    emailReady: boolean;
    emailSent: boolean;
    error?: string;
}

export function challengePage(v: ChallengeView): string {
    const field = (method: string, label: string, autofocus: boolean, placeholder = "123456") => `
        <form method="post" action="/plus/2fa">${csrfField(v.csrf)}<input type="hidden" name="next" value="${esc(v.next)}"><input type="hidden" name="method" value="${method}">
            <label for="code-${method}">${label}</label>
            <input id="code-${method}" class="code" name="code" type="text" inputmode="${method === "recovery" ? "text" : "numeric"}" autocomplete="one-time-code" required ${autofocus ? "autofocus" : ""} placeholder="${placeholder}" maxlength="20">
            <label class="check"><input type="checkbox" name="remember" value="1"> Don't ask again on this browser for 30 days</label>
            <div class="actions"><button type="submit">Verify</button></div>
        </form>`;
    const email = v.hasEmail ? (v.emailReady ? `
        <fieldset><legend>Email code</legend>
            ${v.emailSent ? `<p class="muted">We sent a 6-digit code to ${esc(v.email)}. It works for 10 minutes.</p>${field("email", "Code from the email", !v.hasTotp)}` : `<p class="muted">Get a 6-digit code at ${esc(v.email)}.</p>`}
            <form method="post" action="/plus/2fa/email">${csrfField(v.csrf)}<input type="hidden" name="next" value="${esc(v.next)}"><button class="${v.emailSent ? "secondary" : ""}" type="submit">${v.emailSent ? "Send a new code" : "Email me a code"}</button></form>
        </fieldset>` : `<fieldset><legend>Email code</legend><p class="muted">Email isn't working on this server right now. Use your authenticator app or a recovery code.</p></fieldset>`) : "";
    return layout("Verify it's you", `<div class="card">
        <h1>Verify it's you</h1>
        <p class="muted">Signing in as ${esc(v.email)}. <a href="/plus/login">Not you?</a></p>
        ${notice(v.error)}
        ${v.hasTotp ? `<fieldset><legend>Authenticator app</legend>${field("totp", "6-digit code from your app", true)}</fieldset>` : ""}
        ${email}
        <details style="margin-top:20px"><summary>Use a recovery code</summary>${field("recovery", "Recovery code", false, "xxxx-xxxx-xxxx")}</details>
        </div>`, { narrow: true });
}

export interface EnrollView {
    csrf: string;
    email: string;
    required: boolean;
    totpQr: string;
    totpSecret: string;
    emailReady: boolean;
    emailSent: boolean;
    hasTotp: boolean;
    hasEmail: boolean;
    /** Where to go once set up; carried on every form. */
    next: string;
    error?: string;
    me?: PageUser;
}

export function enrollPage(v: EnrollView): string {
    const q = v.next !== "/" ? `?next=${encodeURIComponent(v.next)}` : "";
    const code = (name: string) => `<label for="${name}">6-digit code</label><input id="${name}" class="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" required maxlength="6" placeholder="123456">`;
    const totp = `<div class="card"><h2>${v.hasTotp ? "Replace your authenticator app" : "Authenticator app"}</h2>
        <p class="muted">Scan this with Google Authenticator, Microsoft Authenticator, 1Password or a similar app, then type the code it shows.</p>
        <div class="qr">${v.totpQr}<div><p class="muted" style="margin:0">Can't scan? Enter this key:</p><code class="link" style="font-size:15px">${esc(v.totpSecret.replace(/(.{4})/g, "$1 ").trim())}</code></div></div>
        <form method="post" action="/plus/2fa/setup/totp${q}">${csrfField(v.csrf)}${code("totp-code")}<div class="actions"><button type="submit">Turn on authenticator</button></div></form></div>`;
    const email = v.hasEmail ? "" : v.emailReady ? `<div class="card"><h2>Email codes</h2>
        ${v.emailSent ? `<p class="muted">We sent a code to ${esc(v.email)}. Type it here to turn on email codes.</p>
            <form method="post" action="/plus/2fa/setup/email${q}">${csrfField(v.csrf)}${code("email-code")}<div class="actions"><button type="submit">Turn on email codes</button></div></form>` : `<p class="muted">Get a code at ${esc(v.email)} each time you sign in on a new browser.</p>`}
        <form method="post" action="/plus/2fa/setup/email/send${q}" class="actions">${csrfField(v.csrf)}<button class="${v.emailSent ? "secondary" : ""}" type="submit">${v.emailSent ? "Send another code" : "Send me a code"}</button></form></div>`
        : `<div class="card"><h2>Email codes</h2><p class="muted">Not available yet: an administrator needs to set up the email server.</p></div>`;
    return layout("Two-step sign-in", `
        <h1>Set up two-step sign-in</h1>
        <p class="muted">${v.required ? "Your organization requires a second step when you sign in. Choose at least one way below to continue." : "Add a second step to protect your account."}</p>
        ${notice(v.error)}
        <div class="split">${totp}${email}</div>
        ${v.required && !v.me ? `<form method="post" action="/plus/logout">${csrfField(v.csrf)}<button class="secondary" type="submit">Sign out</button></form>` : `<p><a href="/plus/account">Back to account</a></p>`}`, { me: v.me });
}

export function recoveryCodesPage(codes: string[], continueTo: string, me?: PageUser): string {
    return layout("Recovery codes", `<div class="card">
        <h1>Save your recovery codes</h1>
        <p>If you lose your phone or can't get email, each of these codes signs you in once. Store them somewhere safe, like a password manager. They won't be shown again.</p>
        <div class="codes">${codes.map((c) => `<span>${esc(c)}</span>`).join("")}</div>
        <div class="actions"><a class="button" href="${esc(continueTo)}">I've saved them, continue</a></div></div>`, { me, narrow: true });
}

export interface MfaSummary {
    hasTotp: boolean;
    hasEmail: boolean;
    emailReady: boolean;
    recoveryLeft: number;
    trustedDevices: number;
    required: boolean;
}

export function accountMfaSection(me: PageUser, m: MfaSummary): string {
    const methods = (m.hasTotp ? 1 : 0) + (m.hasEmail ? 1 : 0);
    const lastLocked = m.required && methods === 1;
    const remove = (what: "totp" | "email", label: string) => lastLocked
        ? `<span class="muted">Required by your organization. Add another method before removing this one.</span>`
        : `<details><summary>${label}</summary><form method="post" action="/plus/account/2fa/${what}/remove" style="margin-top:8px">${csrfField(me.csrf)}
            <label for="pw-${what}">Your password</label><input id="pw-${what}" name="current" type="password" required autocomplete="current-password">
            <button class="danger small" type="submit" style="margin-top:8px">${label}</button></form></details>`;
    return `<div class="card"><h2>Two-step sign-in</h2>
        ${m.required && !methods ? notice("Your organization requires two-step sign-in. Set it up now.") : ""}
        <table><tbody>
        <tr><td><strong>Authenticator app</strong><br><span class="muted">${m.hasTotp ? "On" : "Off"}</span></td>
            <td>${m.hasTotp ? `<a href="/plus/2fa/setup">Replace</a> ${remove("totp", "Remove authenticator")}` : `<a class="button" href="/plus/2fa/setup">Set up</a>`}</td></tr>
        <tr><td><strong>Email codes</strong><br><span class="muted">${m.hasEmail ? `On, sent to ${esc(me.user.email)}` : m.emailReady ? "Off" : "Not available until an administrator sets up email"}</span></td>
            <td>${m.hasEmail ? remove("email", "Turn off email codes") : m.emailReady ? `<a class="button secondary" href="/plus/2fa/setup">Turn on</a>` : ""}</td></tr>
        <tr><td><strong>Recovery codes</strong><br><span class="muted">${methods ? `${m.recoveryLeft} of 10 left` : "Made when you set up a method"}</span></td>
            <td>${methods ? `<form method="post" action="/plus/account/2fa/recovery" class="inline">${csrfField(me.csrf)}<button class="secondary small" type="submit">Make new codes</button></form>` : ""}</td></tr>
        <tr><td><strong>Browsers that skip the code</strong><br><span class="muted">${m.trustedDevices} remembered for 30 days</span></td>
            <td>${m.trustedDevices ? `<form method="post" action="/plus/account/2fa/forget-browsers" class="inline">${csrfField(me.csrf)}<button class="secondary small" type="submit">Forget them</button></form>` : ""}</td></tr>
        </tbody></table></div>`;
}

export interface SettingsView {
    me: PageUser;
    policy: MfaPolicy;
    policyFromEnv: boolean;
    smtp: SmtpSettings;
    fromEnv: Record<SmtpField, boolean>;
    passwordSaved: boolean;
    flash?: { error?: string; ok?: string };
}

export function settingsPage(v: SettingsView): string {
    const env = (field: SmtpField, name: string) => v.fromEnv[field] ? ` <span class="badge">set by ${name}</span>` : "";
    const dis = (field: SmtpField) => v.fromEnv[field] ? " disabled" : "";
    const policies = (Object.keys(POLICY_LABELS) as MfaPolicy[]).map((p) => `<label class="check"><input type="radio" name="policy" value="${p}"${p === v.policy ? " checked" : ""}${v.policyFromEnv ? " disabled" : ""}> ${esc(POLICY_LABELS[p])}</label>`).join("");
    const sec = (value: string, label: string) => `<option value="${value}"${v.smtp.security === value ? " selected" : ""}>${label}</option>`;
    return layout("Settings", `
        ${notice(v.flash?.error)}${notice(v.flash?.ok, "ok")}
        <div class="card"><h2>Two-step sign-in</h2>
            <form method="post" action="/plus/admin/settings/policy">${csrfField(v.me.csrf)}${policies}
                ${v.policyFromEnv ? `<p class="muted">Set by MFA_POLICY on the server.</p>` : `<div class="actions"><button type="submit">Save</button><span class="muted">People without a second step set up are asked to add one next time they open their notes.</span></div>`}
            </form></div>
        <div class="card"><h2>Email server</h2>
            <p class="muted">Used for sign-in codes, invites, password resets and security notices. Fields marked "set by" come from the server's environment variables and can't be changed here.</p>
            <form method="post" action="/plus/admin/settings/email">${csrfField(v.me.csrf)}
                <div class="row"><div><label for="smtp-host">Server${env("host", "SMTP_HOST")}</label><input id="smtp-host" name="host" type="text" placeholder="smtp.example.org" value="${esc(v.smtp.host)}"${dis("host")}></div>
                <div class="fit"><label for="smtp-security">Security${env("security", "SMTP_SECURITY")}</label><select id="smtp-security" name="security"${dis("security")}>${sec("starttls", "STARTTLS (587)")}${sec("tls", "TLS (465)")}${sec("none", "None")}</select></div>
                <div class="fit" style="min-width:100px"><label for="smtp-port">Port${env("port", "SMTP_PORT")}</label><input id="smtp-port" name="port" type="text" inputmode="numeric" value="${esc(v.smtp.port)}"${dis("port")}></div></div>
                <div class="row"><div><label for="smtp-user">Username${env("user", "SMTP_USER")}</label><input id="smtp-user" name="user" type="text" autocomplete="off" value="${esc(v.smtp.user)}"${dis("user")}></div>
                <div><label for="smtp-password">Password${env("password", "SMTP_PASSWORD")}</label><input id="smtp-password" name="password" type="password" autocomplete="new-password" placeholder="${v.passwordSaved ? "Saved; leave blank to keep" : ""}"${dis("password")}></div></div>
                <label for="smtp-from">From address${env("from", "SMTP_FROM")}</label><input id="smtp-from" name="from" type="text" placeholder="TriliumPlus &lt;notes@example.org&gt;" value="${esc(v.smtp.from)}"${dis("from")}>
                <div class="actions"><button type="submit">Save email settings</button></div>
            </form>
            <form method="post" action="/plus/admin/settings/email/test" class="actions">${csrfField(v.me.csrf)}<button class="secondary" type="submit">Send a test email to ${esc(v.me.user.email)}</button></form>
        </div>
        <p><a href="/plus/admin">Back to admin</a></p>`, { me: v.me });
}
