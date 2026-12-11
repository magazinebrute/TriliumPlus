import express, { type NextFunction, type Request, type Response } from "express";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, renameSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import type { Duplex } from "node:stream";

import type { GatewayConfig } from "./config.ts";
import { GatewayDb, hashToken, type Role, type Session, type User } from "./db.ts";
import { InstanceManager } from "./instances.ts";
import { hashPassword, passwordProblem, verifyPassword } from "./passwords.ts";
import { proxyHttp, proxyUpgrade } from "./proxy.ts";
import { RateLimiter } from "./rate_limit.ts";
import { NoteStatsReader, UsageTracker } from "./usage.ts";
import * as views from "./views.ts";

const SESSION_COOKIE = "tplus_sid";
const PRE_COOKIE = "tplus_pre";
const SESSION_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const INVITE_TTL_MS = 72 * 60 * 60 * 1000;
const RESET_TTL_MS = 24 * 60 * 60 * 1000;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
/**
 * Trilium routes that sign in or hand out access by another road than the gateway: password and token logins,
 * the ETAPI and web clipper (token auth), OpenID sign-in, and the setup wizard's sync and restore. The gateway
 * answers them itself, so nobody, signed in or not, can reach them on a user's instance.
 */
export const BLOCKED_PREFIXES = [
    "/api/login/", "/etapi", "/api/clipper", "/api/setup/auth", "/api/setup/sync-seed", "/api/setup/restore",
    "/api/setup/new-document", "/api/setup/sync-from-server", "/callback", "/authenticate", "/set-password"
];

export function isBlocked(url: string | undefined): boolean {
    let pathname: string;
    try {
        pathname = decodeURIComponent((url ?? "/").split(/[?#]/)[0]).toLowerCase().replace(/[\\/]+/g, "/");
    } catch {
        return true;
    }
    return BLOCKED_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

/** Trilium's own cookies, cleared on sign-out so the next person on this browser starts clean. */
const TRILIUM_COOKIES = ["trilium.sid", "trilium-csrf"];

interface Locals {
    user?: User;
    session?: Session;
    sessionToken?: string;
}

type Req = Request & { plus?: Locals };

export interface Gateway {
    app: express.Express;
    server: http.Server;
    db: GatewayDb;
    instances: InstanceManager;
    usage: UsageTracker;
    close(): Promise<void>;
}

export function parseCookies(header: string | undefined): Record<string, string> {
    const cookies: Record<string, string> = {};
    for (const part of (header ?? "").split(";")) {
        const index = part.indexOf("=");
        if (index < 0) continue;
        const name = part.slice(0, index).trim();
        if (!name || name in cookies) continue;
        try { cookies[name] = decodeURIComponent(part.slice(index + 1).trim()); } catch { /* malformed, skip */ }
    }
    return cookies;
}

function safeEqual(a: string, b: string): boolean {
    const left = Buffer.from(a), right = Buffer.from(b);
    return left.length === right.length && timingSafeEqual(left, right);
}

/** Only same-site paths, so a crafted link can't bounce a signed-in user to another site. */
function safeNext(value: unknown): string {
    const next = typeof value === "string" ? value : "";
    return next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/\\") && !next.startsWith("/plus/logout") ? next : "/";
}

function field(req: Request, name: string): string {
    const value = (req.body as Record<string, unknown> | undefined)?.[name];
    return typeof value === "string" ? value : "";
}

export function createGateway(config: GatewayConfig): Gateway {
    const db = new GatewayDb(config.dataDir);
    const instances = new InstanceManager({
        dataDir: config.dataDir,
        triliumMain: config.triliumMain,
        idleMinutes: config.idleMinutes,
        startTimeoutSeconds: config.instanceStartTimeoutSeconds
    });
    const loginLimiter = new RateLimiter();
    const usage = new UsageTracker(db);
    const noteStats = new NoteStatsReader((userId) => instances.userDataDir(userId));

    const app = express();
    app.disable("x-powered-by");
    app.set("trust proxy", process.env.TRUST_PROXY ?? "loopback, uniquelocal");

    const cookieOptions = { httpOnly: true, sameSite: "lax" as const, secure: config.secureCookies, path: "/" };

    /** Accounts plus unused invites, so invites can't be handed out past the limit. */
    const seatsTaken = () => db.countUsers() + db.listPendingInvites().length;
    const atLimit = () => config.maxUsers > 0 && seatsTaken() >= config.maxUsers;

    const baseUrl = (req: Request) => config.publicUrl ?? `${req.protocol}://${req.get("host")}`;

    function loadSession(cookieHeader: string | undefined): Locals {
        const token = parseCookies(cookieHeader)[SESSION_COOKIE];
        if (!token) return {};
        const session = db.getSession(token);
        if (!session || session.stage !== "full") return {};
        const user = db.getUser(session.user_id);
        if (!user || user.status !== "active") return {};
        if (Date.now() - session.last_seen_at > 60_000) db.touchSession(session.id_hash);
        return { user, session, sessionToken: token };
    }

    function preToken(req: Request, res: Response): string {
        const existing = parseCookies(req.headers.cookie)[PRE_COOKIE];
        if (existing && /^[A-Za-z0-9_-]{20,}$/.test(existing)) return existing;
        const token = randomBytes(24).toString("base64url");
        res.cookie(PRE_COOKIE, token, { ...cookieOptions, maxAge: 2 * 60 * 60 * 1000 });
        return token;
    }

    function checkPreCsrf(req: Request): boolean {
        const expected = parseCookies(req.headers.cookie)[PRE_COOKIE];
        return !!expected && safeEqual(field(req, "_csrf"), expected);
    }

    function startSession(req: Request, res: Response, user: User) {
        const { token } = db.createSession(user.id, SESSION_MAX_AGE_MS, req.ip ?? null, req.get("user-agent") ?? null);
        res.cookie(SESSION_COOKIE, token, { ...cookieOptions, maxAge: SESSION_MAX_AGE_MS });
        res.clearCookie(PRE_COOKIE, cookieOptions);
        db.markLogin(user.id);
        // Warm up the user's notes while the browser follows the redirect.
        instances.ensure(user.id).catch((error: unknown) => console.error(`[gateway] could not start notes for user ${user.id}:`, error));
    }

    function endSession(req: Request, res: Response) {
        const locals = loadSession(req.headers.cookie);
        if (locals.session) {
            db.deleteSessionByHash(locals.session.id_hash);
            db.audit("sign-out", locals.user!, locals.user!, req.ip ?? null);
        }
        res.clearCookie(SESSION_COOKIE, cookieOptions);
        for (const name of TRILIUM_COOKIES) res.clearCookie(name, { path: "/" });
    }

    const me = (req: Req): views.PageUser => ({ user: req.plus!.user!, csrf: req.plus!.session!.csrf });

    function requireUser(req: Req, res: Response, next: NextFunction) {
        const locals = loadSession(req.headers.cookie);
        if (!locals.user) {
            res.redirect(303, `/plus/login?next=${encodeURIComponent(req.originalUrl)}`);
            return;
        }
        req.plus = locals;
        if (req.method === "POST" && !safeEqual(field(req, "_csrf"), locals.session!.csrf)) {
            res.status(403).send(views.messagePage("Form expired", "That form was out of date. Go back, reload the page and try again.", me(req)));
            return;
        }
        next();
    }

    function requireAdmin(req: Req, res: Response, next: NextFunction) {
        requireUser(req, res, () => {
            if (req.plus!.user!.role === "member") {
                res.status(403).send(views.messagePage("Admins only", "Only administrators can open this page.", me(req)));
                return;
            }
            next();
        });
    }

    const plus = express.Router();
    plus.use(express.urlencoded({ extended: false, limit: "32kb" }));
    plus.use((_req, res, next) => {
        res.set({
            "Cache-Control": "no-store",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        });
        next();
    });

    plus.get("/healthz", (_req, res) => {
        res.json({ ok: true });
    });

    // First run: create the owner.

    plus.get("/setup", (req, res) => {
        if (db.countUsers() > 0) return res.redirect(303, "/plus/login");
        res.send(views.setupPage(preToken(req, res)));
    });

    plus.post("/setup", async (req, res) => {
        if (db.countUsers() > 0) return res.redirect(303, "/plus/login");
        if (!checkPreCsrf(req)) return res.status(403).send(views.setupPage(preToken(req, res), "That form expired. Please try again."));
        const name = field(req, "name").trim(), email = field(req, "email").trim(), password = field(req, "password");
        const fail = (message: string) => res.status(400).send(views.setupPage(preToken(req, res), message, { name, email }));
        if (!name) return fail("Enter your name.");
        if (!EMAIL_PATTERN.test(email)) return fail("Enter a valid email address.");
        const problem = passwordProblem(password, email);
        if (problem) return fail(problem);
        if (password !== field(req, "confirm")) return fail("The passwords don't match.");
        const hash = await hashPassword(password);
        const owner = db.db.transaction(() => db.countUsers() === 0 ? db.createUser(email, name, "owner", hash) : undefined)();
        if (!owner) return res.redirect(303, "/plus/login");
        db.audit("owner-created", owner, owner, req.ip ?? null);
        startSession(req, res, owner);
        res.redirect(303, "/plus/admin");
    });

    // Sign in and out.

    plus.get("/login", (req, res) => {
        if (db.countUsers() === 0) return res.redirect(303, "/plus/setup");
        if (loadSession(req.headers.cookie).user) return res.redirect(303, safeNext(req.query.next));
        const info = req.query.reset === "1" ? "Password changed. Sign in with your new password." : undefined;
        res.send(views.loginPage(preToken(req, res), safeNext(req.query.next), undefined, undefined, info));
    });

    plus.post("/login", async (req, res) => {
        const email = field(req, "email").trim(), password = field(req, "password"), next = safeNext(field(req, "next"));
        const ip = req.ip ?? "";
        const fail = (status: number, message: string) => res.status(status).send(views.loginPage(preToken(req, res), next, message, email));
        if (!checkPreCsrf(req)) return fail(403, "That form expired. Please sign in again.");
        const blocked = loginLimiter.blocked(ip, email);
        if (blocked) {
            db.audit("sign-in-blocked", null, db.getUserByEmail(email) ?? null, ip, `${blocked} limit`);
            return fail(429, "Too many attempts. Wait 15 minutes, then try again.");
        }
        const user = db.getUserByEmail(email);
        const valid = await verifyPassword(password, user?.password_hash);
        if (!user || !valid || user.status !== "active") {
            loginLimiter.fail(ip, email);
            db.audit("sign-in-failed", null, user ?? null, ip, user ? (user.status !== "active" ? "account disabled" : "wrong password") : `unknown email ${email.slice(0, 100)}`);
            return fail(401, "That email and password don't match an active account.");
        }
        loginLimiter.succeed(email);
        db.audit("sign-in", user, user, ip);
        startSession(req, res, user);
        res.redirect(303, next);
    });

    plus.post("/logout", (req, res) => {
        endSession(req, res);
        res.redirect(303, "/plus/login");
    });

    // Invite and reset links.

    for (const kind of ["invite", "reset"] as const) {
        plus.get(`/${kind}/:token`, (req, res) => {
            const token = db.getUsableToken(kind, req.params.token);
            if (!token) return res.status(410).send(views.messagePage("Link expired", "This link has expired or was already used. Ask an administrator for a new one."));
            res.send(views.acceptPage(kind, req.params.token, preToken(req, res), token.email));
        });

        plus.post(`/${kind}/:token`, async (req, res) => {
            const token = db.getUsableToken(kind, req.params.token);
            if (!token) return res.status(410).send(views.messagePage("Link expired", "This link has expired or was already used. Ask an administrator for a new one."));
            const name = field(req, "name").trim(), password = field(req, "password");
            const fail = (message: string) => res.status(400).send(views.acceptPage(kind, req.params.token, preToken(req, res), token.email, message, name));
            if (!checkPreCsrf(req)) return fail("That form expired. Please try again.");
            if (kind === "invite" && !name) return fail("Enter your name.");
            const problem = passwordProblem(password, token.email);
            if (problem) return fail(problem);
            if (password !== field(req, "confirm")) return fail("The passwords don't match.");
            const hash = await hashPassword(password);

            if (kind === "invite") {
                // The invite already holds a seat; this only bites if MAX_USERS was lowered after it was sent.
                if (config.maxUsers > 0 && db.countUsers() >= config.maxUsers) {
                    return res.status(409).send(views.messagePage("No room left", "This server has reached its user limit. Ask an administrator to make room, then try the link again."));
                }
                const user = db.db.transaction(() => {
                    if (!db.useToken(token.id_hash) || db.getUserByEmail(token.email)) return undefined;
                    return db.createUser(token.email, name, token.role, hash);
                })();
                if (!user) return res.status(409).send(views.messagePage("Already used", "This invite was already used, or that email already has an account."));
                db.audit("invite-accepted", user, user, req.ip ?? null);
                startSession(req, res, user);
                return res.redirect(303, "/");
            }

            const user = token.user_id !== null ? db.getUser(token.user_id) : undefined;
            if (!user || !db.useToken(token.id_hash)) return res.status(410).send(views.messagePage("Link expired", "This link has expired or was already used."));
            db.setPasswordHash(user.id, hash);
            db.deleteSessionsForUser(user.id);
            db.audit("password-reset-completed", user, user, req.ip ?? null);
            res.redirect(303, "/plus/login?reset=1");
        });
    }

    // The signed-in user's own account.

    plus.get("/account", requireUser, (req: Req, res) => {
        const flash = { ok: req.query.ok === "password" ? "Password changed." : req.query.ok === "others" ? "Signed out on your other browsers." : undefined };
        res.send(views.accountPage(me(req), db.listSessions(req.plus!.user!.id), req.plus!.session!.id_hash, flash));
    });

    plus.post("/account/password", requireUser, async (req: Req, res) => {
        const user = req.plus!.user!;
        const password = field(req, "password");
        const fail = (message: string) => res.status(400).send(views.accountPage(me(req), db.listSessions(user.id), req.plus!.session!.id_hash, { error: message }));
        if (!(await verifyPassword(field(req, "current"), user.password_hash))) return fail("Your current password is not right.");
        const problem = passwordProblem(password, user.email);
        if (problem) return fail(problem);
        if (password !== field(req, "confirm")) return fail("The new passwords don't match.");
        db.setPasswordHash(user.id, await hashPassword(password));
        db.deleteSessionsForUser(user.id, req.plus!.session!.id_hash);
        db.audit("password-changed", user, user, req.ip ?? null);
        res.redirect(303, "/plus/account?ok=password");
    });

    plus.post("/account/sign-out-others", requireUser, (req: Req, res) => {
        db.deleteSessionsForUser(req.plus!.user!.id, req.plus!.session!.id_hash);
        db.audit("signed-out-other-sessions", req.plus!.user!, req.plus!.user!, req.ip ?? null);
        res.redirect(303, "/plus/account?ok=others");
    });

    // Organization admin.

    function adminView(req: Req, flash?: views.AdminView["flash"]): string {
        const running = new Map(instances.status().map((s) => [s.userId, { lastActivity: s.lastActivity }]));
        return views.adminPage({ me: me(req), users: db.listUsers(), invites: db.listPendingInvites(), running, maxUsers: config.maxUsers, flash });
    }

    plus.get("/admin", requireAdmin, (req: Req, res) => {
        res.send(adminView(req));
    });

    function insightRows(): views.InsightRow[] {
        usage.flush();
        const activity = db.activitySummary();
        return db.listUsers().map((user) => ({ user, activity: activity.get(user.id), stats: noteStats.get(user.id), running: instances.isRunning(user.id) }));
    }

    plus.get("/admin/insights", requireAdmin, (req: Req, res) => {
        const sort = (String(req.query.sort ?? "last-active") in views.INSIGHT_SORTS ? String(req.query.sort ?? "last-active") : "last-active") as views.InsightSort;
        res.send(views.insightsPage(me(req), insightRows(), sort, db.dailyActiveUsers(30), config.maxUsers));
    });

    plus.get("/admin/insights.csv", requireAdmin, (req: Req, res) => {
        db.audit("insights-exported", req.plus!.user!, null, req.ip ?? null);
        res.set({ "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": `attachment; filename="triliumplus-users-${new Date().toISOString().slice(0, 10)}.csv"` });
        res.send(views.insightsCsv(insightRows()));
    });

    plus.get("/admin/log", requireAdmin, (req: Req, res) => {
        res.send(views.auditPage(me(req), db.listAudit(500)));
    });

    plus.post("/admin/invites", requireAdmin, (req: Req, res) => {
        const actor = req.plus!.user!;
        const email = field(req, "email").trim();
        const role = (field(req, "role") || "member") as Role;
        if (!EMAIL_PATTERN.test(email)) return res.status(400).send(adminView(req, { error: "Enter a valid email address." }));
        if (role !== "member" && !(role === "admin" && actor.role === "owner")) return res.status(403).send(adminView(req, { error: "Only the owner can invite administrators." }));
        if (db.getUserByEmail(email)) return res.status(409).send(adminView(req, { error: `${email} already has an account.` }));
        const replacing = db.listPendingInvites().some((t) => t.email.toLowerCase() === email.toLowerCase());
        if (!replacing && atLimit()) {
            return res.status(409).send(adminView(req, { error: `This server allows ${config.maxUsers} users, counting disabled accounts and pending invites. Delete an account or revoke an invite first, or raise MAX_USERS.` }));
        }
        const token = db.createToken("invite", email, role, null, actor.id, INVITE_TTL_MS);
        db.audit("invite-created", actor, { id: 0, email }, req.ip ?? null, role);
        res.send(adminView(req, { ok: `Invite created for ${email}. It expires in 72 hours.`, link: `${baseUrl(req)}/plus/invite/${token}`, linkLabel: `Invite link for ${email}` }));
    });

    plus.post("/admin/invites/:id/revoke", requireAdmin, (req: Req, res) => {
        const id = String(req.params.id);
        const invite = db.listPendingInvites().find((t) => t.id_hash === id);
        if (invite) {
            db.revokeToken(id);
            db.audit("invite-revoked", req.plus!.user!, { id: 0, email: invite.email }, req.ip ?? null);
        }
        res.redirect(303, "/plus/admin");
    });

    /** Loads the target user and checks the actor may manage them: never yourself or the owner; admins only manage members. */
    function target(req: Req, res: Response): User | undefined {
        const actor = req.plus!.user!;
        const user = db.getUser(Number(req.params.id));
        if (!user) {
            res.status(404).send(adminView(req, { error: "That user no longer exists." }));
            return undefined;
        }
        if (user.id === actor.id || user.role === "owner" || (actor.role !== "owner" && user.role !== "member")) {
            res.status(403).send(adminView(req, { error: "You can't change that account." }));
            return undefined;
        }
        return user;
    }

    plus.post("/admin/users/:id/disable", requireAdmin, async (req: Req, res) => {
        const user = target(req, res);
        if (!user) return;
        db.setUserStatus(user.id, "disabled");
        db.deleteSessionsForUser(user.id);
        await instances.stop(user.id);
        db.audit("user-disabled", req.plus!.user!, user, req.ip ?? null);
        res.send(adminView(req, { ok: `${user.email} is disabled and signed out. Their notes are kept.` }));
    });

    plus.post("/admin/users/:id/enable", requireAdmin, (req: Req, res) => {
        const user = target(req, res);
        if (!user) return;
        db.setUserStatus(user.id, "active");
        db.audit("user-enabled", req.plus!.user!, user, req.ip ?? null);
        res.send(adminView(req, { ok: `${user.email} can sign in again.` }));
    });

    plus.post("/admin/users/:id/role", requireAdmin, (req: Req, res) => {
        if (req.plus!.user!.role !== "owner") return res.status(403).send(adminView(req, { error: "Only the owner can change roles." }));
        const user = target(req, res);
        if (!user) return;
        const role = field(req, "role");
        if (role !== "admin" && role !== "member") return res.status(400).send(adminView(req, { error: "Pick admin or member." }));
        db.setUserRole(user.id, role);
        db.audit("role-changed", req.plus!.user!, user, req.ip ?? null, `${user.role} to ${role}`);
        res.send(adminView(req, { ok: `${user.email} is now ${role === "admin" ? "an admin" : "a member"}.` }));
    });

    plus.post("/admin/users/:id/reset-password", requireAdmin, (req: Req, res) => {
        const user = target(req, res);
        if (!user) return;
        const token = db.createToken("reset", user.email, user.role, user.id, req.plus!.user!.id, RESET_TTL_MS);
        db.audit("password-reset-created", req.plus!.user!, user, req.ip ?? null);
        res.send(adminView(req, { ok: `Reset link created for ${user.email}. It expires in 24 hours; their current password keeps working until they use it.`, link: `${baseUrl(req)}/plus/reset/${token}`, linkLabel: `Password reset link for ${user.email}` }));
    });

    plus.post("/admin/users/:id/delete", requireAdmin, async (req: Req, res) => {
        const user = target(req, res);
        if (!user) return;
        if (field(req, "confirm").trim().toLowerCase() !== user.email.toLowerCase()) {
            return res.status(400).send(adminView(req, { error: `Type ${user.email} exactly to delete that account.` }));
        }
        await instances.stop(user.id);
        const userDir = instances.userDataDir(user.id);
        let kept = "";
        if (existsSync(userDir)) {
            // Moved aside rather than erased, so a mistaken delete can still be undone from the server.
            const trash = path.join(config.dataDir, "deleted");
            mkdirSync(trash, { recursive: true });
            kept = path.join(trash, `${user.id}-${user.email.replace(/[^A-Za-z0-9@._-]/g, "_")}-${Date.now()}`);
            renameSync(userDir, kept);
        }
        db.deleteUser(user.id);
        db.audit("user-deleted", req.plus!.user!, user, req.ip ?? null, kept ? `notes moved to ${path.relative(config.dataDir, kept)}` : "no notes");
        res.send(adminView(req, { ok: `${user.email} was deleted.${kept ? " Their notes were moved to the server's deleted folder." : ""}` }));
    });

    app.use("/plus", plus);

    // Trilium's own sign-in and sign-out lead to the gateway's.
    app.get("/login", (_req, res) => res.redirect(303, "/plus/login"));
    app.post("/logout", (req, res) => {
        endSession(req, res);
        res.redirect(303, "/plus/login");
    });

    // Any other /plus address is not a page.
    app.use("/plus", (req, res) => {
        if (!loadSession(req.headers.cookie).user) return res.redirect(303, "/plus/login");
        res.status(404).send(views.messagePage("Not found", "There is no page at this address."));
    });

    // Everything else belongs to the signed-in user's own Trilium. Without a session, every request,
    // page or API call alike, is sent to the sign-in screen and never reaches an instance.
    app.use((req, res) => {
        const { user } = loadSession(req.headers.cookie);
        if (!user) {
            if (db.countUsers() === 0) return res.redirect(303, "/plus/setup");
            const next = req.method === "GET" && !isBlocked(req.originalUrl) ? `?next=${encodeURIComponent(req.originalUrl)}` : "";
            return res.redirect(303, `/plus/login${next}`);
        }
        if (isBlocked(req.originalUrl)) {
            return res.status(404).send(views.messagePage("Not available", "TriliumPlus signs you in through its own sign-in page, so this Trilium address is turned off."));
        }
        usage.hit(user.id);
        instances.ensure(user.id).then(
            (port) => proxyHttp(req, res, port, () => instances.touch(user.id)),
            (error: unknown) => {
                console.error(`[gateway] notes for user ${user.id} failed to start:`, error);
                if (!res.headersSent) res.status(503).send(views.messagePage("Notes unavailable", "Your notes could not be started. Try again in a minute; if it keeps happening, tell an administrator."));
            }
        );
    });

    const server = http.createServer(app);
    const upgraded = new Set<Duplex>();
    server.on("upgrade", (req: http.IncomingMessage, socket: Duplex, head: Buffer) => {
        upgraded.add(socket);
        socket.once("close", () => upgraded.delete(socket));
        const { user } = loadSession(req.headers.cookie);
        if (!user || (req.url ?? "").startsWith("/plus/") || isBlocked(req.url)) {
            socket.end("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
            return;
        }
        instances.ensure(user.id).then((port) => {
            instances.socketOpened(user.id);
            proxyUpgrade(req, socket, head, port, () => {
                instances.touch(user.id);
                usage.touch(user.id);
            }, () => instances.socketClosed(user.id));
        }, () => socket.end("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n"));
    });

    const pruner = setInterval(() => db.prune(), 60 * 60 * 1000);
    pruner.unref();
    instances.startSweeper();
    usage.start();

    return {
        app, server, db, instances, usage,
        async close() {
            clearInterval(pruner);
            const closed = new Promise<void>((resolve) => server.close(() => resolve()));
            server.closeAllConnections();
            for (const socket of upgraded) socket.destroy();
            await closed;
            await instances.stopAll();
            usage.stop();
            db.close();
        }
    };
}

export { hashToken };
