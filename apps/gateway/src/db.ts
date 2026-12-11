import Database, { type Database as DatabaseType } from "better-sqlite3";
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import path from "node:path";

export type Role = "owner" | "admin" | "member";
export type UserStatus = "active" | "disabled";

export interface User {
    id: number;
    email: string;
    name: string;
    role: Role;
    status: UserStatus;
    password_hash: string;
    created_at: number;
    last_login_at: number | null;
    /** Last request or live-update traffic to their notes, saved at most once a minute. */
    last_active_at: number | null;
}

export interface UserActivity {
    user_id: number;
    active_days_30: number;
    requests_30: number;
    sign_ins_30: number;
    failed_sign_ins_30: number;
}

export interface Session {
    id_hash: string;
    user_id: number;
    csrf: string;
    /** "full" once every sign-in step is done; step 4 adds the second-factor stage. */
    stage: string;
    created_at: number;
    last_seen_at: number;
    expires_at: number;
    ip: string | null;
    user_agent: string | null;
}

export type TokenKind = "invite" | "reset";

export interface Token {
    id_hash: string;
    kind: TokenKind;
    email: string;
    role: Role;
    user_id: number | null;
    created_by: number | null;
    created_at: number;
    expires_at: number;
    used_at: number | null;
}

export interface AuditEntry {
    id: number;
    at: number;
    actor_id: number | null;
    actor_email: string | null;
    action: string;
    target_id: number | null;
    target_email: string | null;
    ip: string | null;
    detail: string | null;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_login_at INTEGER
);
CREATE TABLE IF NOT EXISTS sessions (
    id_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT 'full',
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ip TEXT,
    user_agent TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS tokens (
    id_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('invite', 'reset')),
    email TEXT NOT NULL COLLATE NOCASE,
    role TEXT NOT NULL,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    at INTEGER NOT NULL,
    actor_id INTEGER,
    actor_email TEXT,
    action TEXT NOT NULL,
    target_id INTEGER,
    target_email TEXT,
    ip TEXT,
    detail TEXT
);
CREATE INDEX IF NOT EXISTS audit_at ON audit(at);
CREATE TABLE IF NOT EXISTS activity_days (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    day TEXT NOT NULL,
    requests INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, day)
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
`;

export const AUDIT_RETENTION_DAYS = 90;
const DAY = 24 * 60 * 60 * 1000;

export function hashToken(token: string): string {
    return createHash("sha256").update(token).digest("hex");
}

export function newToken(): string {
    return randomBytes(32).toString("base64url");
}

export class GatewayDb {
    readonly db: DatabaseType;

    constructor(dataDir: string) {
        mkdirSync(dataDir, { recursive: true });
        this.db = new Database(path.join(dataDir, "gateway.db"));
        this.db.pragma("journal_mode = WAL");
        this.db.pragma("foreign_keys = ON");
        this.db.exec(SCHEMA);
        this.migrate();
    }

    private migrate() {
        const columns = (this.db.prepare("PRAGMA table_info(users)").all() as { name: string }[]).map((c) => c.name);
        if (!columns.includes("last_active_at")) this.db.exec("ALTER TABLE users ADD COLUMN last_active_at INTEGER");
    }

    close() {
        this.db.close();
    }

    // Settings

    getSetting(key: string): string | undefined {
        const row = this.db.prepare("SELECT value FROM settings WHERE key = ?").get(key) as { value: string } | undefined;
        return row?.value;
    }

    setSetting(key: string, value: string) {
        this.db.prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(key, value);
    }

    // Users

    countUsers(): number {
        return (this.db.prepare("SELECT COUNT(*) AS n FROM users").get() as { n: number }).n;
    }

    listUsers(): User[] {
        return this.db.prepare("SELECT * FROM users ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, email").all() as User[];
    }

    getUser(id: number): User | undefined {
        return this.db.prepare("SELECT * FROM users WHERE id = ?").get(id) as User | undefined;
    }

    getUserByEmail(email: string): User | undefined {
        return this.db.prepare("SELECT * FROM users WHERE email = ?").get(email.trim()) as User | undefined;
    }

    createUser(email: string, name: string, role: Role, passwordHash: string): User {
        const info = this.db.prepare("INSERT INTO users (email, name, role, password_hash, created_at) VALUES (?, ?, ?, ?, ?)")
            .run(email.trim(), name.trim(), role, passwordHash, Date.now());
        return this.getUser(Number(info.lastInsertRowid))!;
    }

    setUserStatus(id: number, status: UserStatus) {
        this.db.prepare("UPDATE users SET status = ? WHERE id = ?").run(status, id);
    }

    setUserRole(id: number, role: Role) {
        this.db.prepare("UPDATE users SET role = ? WHERE id = ?").run(role, id);
    }

    setUserName(id: number, name: string) {
        this.db.prepare("UPDATE users SET name = ? WHERE id = ?").run(name.trim(), id);
    }

    setPasswordHash(id: number, hash: string) {
        this.db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(hash, id);
    }

    markLogin(id: number) {
        this.db.prepare("UPDATE users SET last_login_at = ? WHERE id = ?").run(Date.now(), id);
    }

    deleteUser(id: number) {
        this.db.prepare("DELETE FROM users WHERE id = ?").run(id);
    }

    // Sessions

    createSession(userId: number, maxAgeMs: number, ip: string | null, userAgent: string | null): { token: string; session: Session } {
        const token = newToken();
        const now = Date.now();
        const session: Session = {
            id_hash: hashToken(token),
            user_id: userId,
            csrf: newToken(),
            stage: "full",
            created_at: now,
            last_seen_at: now,
            expires_at: now + maxAgeMs,
            ip,
            user_agent: userAgent ? userAgent.slice(0, 300) : null
        };
        this.db.prepare(`INSERT INTO sessions (id_hash, user_id, csrf, stage, created_at, last_seen_at, expires_at, ip, user_agent)
            VALUES (@id_hash, @user_id, @csrf, @stage, @created_at, @last_seen_at, @expires_at, @ip, @user_agent)`).run(session);
        return { token, session };
    }

    getSession(token: string): Session | undefined {
        const session = this.db.prepare("SELECT * FROM sessions WHERE id_hash = ?").get(hashToken(token)) as Session | undefined;
        if (session && session.expires_at <= Date.now()) {
            this.deleteSessionByHash(session.id_hash);
            return undefined;
        }
        return session;
    }

    touchSession(idHash: string) {
        this.db.prepare("UPDATE sessions SET last_seen_at = ? WHERE id_hash = ?").run(Date.now(), idHash);
    }

    listSessions(userId: number): Session[] {
        return this.db.prepare("SELECT * FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_seen_at DESC").all(userId, Date.now()) as Session[];
    }

    deleteSessionByHash(idHash: string) {
        this.db.prepare("DELETE FROM sessions WHERE id_hash = ?").run(idHash);
    }

    deleteSessionsForUser(userId: number, exceptHash?: string) {
        this.db.prepare("DELETE FROM sessions WHERE user_id = ? AND id_hash IS NOT ?").run(userId, exceptHash ?? null);
    }

    // Invite and reset tokens

    createToken(kind: TokenKind, email: string, role: Role, userId: number | null, createdBy: number | null, ttlMs: number): string {
        const token = newToken();
        const now = Date.now();
        if (kind === "invite") {
            // A new invite replaces any earlier unused one for the same address.
            this.db.prepare("DELETE FROM tokens WHERE kind = 'invite' AND email = ? AND used_at IS NULL").run(email.trim());
        } else if (userId !== null) {
            this.db.prepare("DELETE FROM tokens WHERE kind = 'reset' AND user_id = ? AND used_at IS NULL").run(userId);
        }
        this.db.prepare(`INSERT INTO tokens (id_hash, kind, email, role, user_id, created_by, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(hashToken(token), kind, email.trim(), role, userId, createdBy, now, now + ttlMs);
        return token;
    }

    getUsableToken(kind: TokenKind, token: string): Token | undefined {
        const row = this.db.prepare("SELECT * FROM tokens WHERE id_hash = ? AND kind = ?").get(hashToken(token), kind) as Token | undefined;
        if (!row || row.used_at !== null || row.expires_at <= Date.now()) return undefined;
        return row;
    }

    useToken(idHash: string): boolean {
        return this.db.prepare("UPDATE tokens SET used_at = ? WHERE id_hash = ? AND used_at IS NULL").run(Date.now(), idHash).changes === 1;
    }

    listPendingInvites(): Token[] {
        return this.db.prepare("SELECT * FROM tokens WHERE kind = 'invite' AND used_at IS NULL AND expires_at > ? ORDER BY created_at DESC").all(Date.now()) as Token[];
    }

    revokeToken(idHash: string) {
        this.db.prepare("DELETE FROM tokens WHERE id_hash = ?").run(idHash);
    }

    // Usage

    /** Adds request counts per user for one UTC day and moves each user's last-active time forward. */
    recordActivity(hits: Map<number, { requests: number; lastAt: number }>) {
        const addDay = this.db.prepare(`INSERT INTO activity_days (user_id, day, requests) VALUES (?, ?, ?)
            ON CONFLICT(user_id, day) DO UPDATE SET requests = requests + excluded.requests`);
        const setActive = this.db.prepare("UPDATE users SET last_active_at = MAX(COALESCE(last_active_at, 0), ?) WHERE id = ?");
        this.db.transaction(() => {
            for (const [userId, { requests, lastAt }] of hits) {
                if (!this.getUser(userId)) continue;
                addDay.run(userId, new Date(lastAt).toISOString().slice(0, 10), requests);
                setActive.run(lastAt, userId);
            }
        })();
    }

    activitySummary(now = Date.now()): Map<number, UserActivity> {
        const since = now - 30 * DAY;
        const sinceDay = new Date(since).toISOString().slice(0, 10);
        const rows = this.db.prepare(`
            SELECT u.id AS user_id,
                (SELECT COUNT(*) FROM activity_days a WHERE a.user_id = u.id AND a.day > ?) AS active_days_30,
                (SELECT COALESCE(SUM(requests), 0) FROM activity_days a WHERE a.user_id = u.id AND a.day > ?) AS requests_30,
                (SELECT COUNT(*) FROM audit WHERE target_id = u.id AND action IN ('sign-in', 'invite-accepted', 'owner-created') AND at > ?) AS sign_ins_30,
                (SELECT COUNT(*) FROM audit WHERE target_id = u.id AND action IN ('sign-in-failed', 'sign-in-blocked') AND at > ?) AS failed_sign_ins_30
            FROM users u`).all(sinceDay, sinceDay, since, since) as UserActivity[];
        return new Map(rows.map((row) => [row.user_id, row]));
    }

    /** Distinct users active on each of the last `days` UTC days, oldest first. */
    dailyActiveUsers(days: number, now = Date.now()): { day: string; users: number }[] {
        const counts = new Map((this.db.prepare("SELECT day, COUNT(*) AS users FROM activity_days WHERE day > ? GROUP BY day")
            .all(new Date(now - days * DAY).toISOString().slice(0, 10)) as { day: string; users: number }[]).map((r) => [r.day, r.users]));
        return Array.from({ length: days }, (_, i) => {
            const day = new Date(now - (days - 1 - i) * DAY).toISOString().slice(0, 10);
            return { day, users: counts.get(day) ?? 0 };
        });
    }

    // Audit log

    audit(action: string, actor: Pick<User, "id" | "email"> | null, target: Pick<User, "id" | "email"> | null, ip: string | null, detail?: string) {
        this.db.prepare(`INSERT INTO audit (at, actor_id, actor_email, action, target_id, target_email, ip, detail)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(Date.now(), actor?.id ?? null, actor?.email ?? null, action, target?.id ?? null, target?.email ?? null, ip, detail ?? null);
    }

    listAudit(limit = 200): AuditEntry[] {
        return this.db.prepare("SELECT * FROM audit ORDER BY at DESC, id DESC LIMIT ?").all(limit) as AuditEntry[];
    }

    /** Drops expired sessions and tokens and audit entries past retention. */
    prune() {
        const now = Date.now();
        this.db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(now);
        this.db.prepare("DELETE FROM tokens WHERE expires_at <= ? OR (used_at IS NOT NULL AND used_at <= ?)").run(now, now - 30 * DAY);
        this.db.prepare("DELETE FROM audit WHERE at <= ?").run(now - AUDIT_RETENTION_DAYS * DAY);
        this.db.prepare("DELETE FROM activity_days WHERE day <= ?").run(new Date(now - 400 * DAY).toISOString().slice(0, 10));
    }
}
