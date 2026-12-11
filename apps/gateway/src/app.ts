import express, { type NextFunction, type Request, type Response } from "express";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, renameSync } from "node:fs";
import http from "node:http";
import path from "node:path";
import type { Duplex } from "node:stream";

import type { GatewayConfig } from "./config.ts";
import { GatewayDb, hashToken, type Role, type Session, type SessionStage, type User } from "./db.ts";
import { InstanceManager } from "./instances.ts";
import { Mailer, SMTP_ENV, type SendMail, sendWithNodemailer, type SmtpField } from "./mailer.ts";
import { hashPassword, passwordProblem, verifyPassword } from "./passwords.ts";
import { proxyHttp, proxyUpgrade } from "./proxy.ts";
import { RateLimiter } from "./rate_limit.ts";
import { SecretBox } from "./secrets.ts";
import { matchTotp, newRecoveryCodes, newTotpSecret, normalizeRecoveryCode, qrSvg, sixDigitCode } from "./totp.ts";
import { NoteStatsReader, UsageTracker } from "./usage.ts";
import * as views from "./views.ts";

const SESSION_COOKIE = "tplus_sid";
const PRE_COOKIE = "tplus_pre";
const DEVICE_COOKIE = "tplus_dev";
const SESSION_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
/** A session waiting on a second factor or on setting one up. */
const PENDING_MAX_AGE_MS = 15 * 60 * 1000;
const DEVICE_MAX_AGE_MS = 400 * 24 * 60 * 60 * 1000;
const TRUST_DEVICE_MS = 30 * 24 * 60 * 60 * 1000;
const EMAIL_CODE_TTL_MS = 10 * 60 * 1000;
const EMAIL_CODE_GAP_MS = 60 * 1000;
const EMAIL_CODES_PER_HOUR = 5;
const EMAIL_CODE_TRIES = 5;
const MFA_FAILURES_ALLOWED = 5;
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
    /** The session's stage, or "enroll" for a full session whose owner must still set up a second factor. */
    stage?: SessionStage;
}

export interface GatewayDeps {
    /** Replaces the SMTP transport, for tests. */
    sendMail?: SendMail;
    env?: NodeJS.ProcessEnv;
}

type Req = Request & { plus?: Locals };

export interface Gateway {
    app: express.Express;
    server: http.Server;
    db: GatewayDb;
    instances: InstanceManager;
    usage: UsageTracker;
    mailer: Mailer;
    box: SecretBox;
    /** Resolves once INITIAL_ADMIN_* has been applied, if it was set. */
    initialAdmin: Promise<void>;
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

/**
 * Creates the administrator from INITIAL_ADMIN_EMAIL and INITIAL_ADMIN_PASSWORD on an empty install, so a
 * server set up by Virtualmin isn't left open for the first visitor to claim. Without them, the first
 * person to open the site creates the administrator on the setup page.
 */
async function createInitialAdmin(db: GatewayDb, env: NodeJS.ProcessEnv): Promise<void> {
    const email = env.INITIAL_ADMIN_EMAIL?.trim(), password = env.INITIAL_ADMIN_PASSWORD ?? "";
    if (!email || !password || db.countUsers() > 0) return;
    if (!EMAIL_PATTERN.test(email)) {
        console.error(`[gateway] INITIAL_ADMIN_EMAIL "${email}" isn't an email address; open the site to create the administrator instead.`);
        return;
    }
    const problem = passwordProblem(password);
    if (problem) {
        console.error(`[gateway] INITIAL_ADMIN_PASSWORD was not used: ${problem}`);
        return;
    }
    const hash = await hashPassword(password);
    const name = env.INITIAL_ADMIN_NAME?.trim() || "Administrator";
    const owner = db.db.transaction(() => db.countUsers() === 0 ? db.createUser(email, name, "owner", hash) : undefined)();
    if (owner) {
        db.audit("owner-created", null, owner, null, "from INITIAL_ADMIN_EMAIL");
        console.log(`[gateway] created the administrator ${email}`);
    }
}

export function createGateway(config: GatewayConfig, deps: GatewayDeps = {}): Gateway {
    const env = deps.env ?? process.env;
    const db = new GatewayDb(config.dataDir);
    const box = SecretBox.load(config.dataDir, env.SECRET_KEY);
    const mailer = new Mailer(db, box, env, deps.sendMail ?? sendWithNodemailer);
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

    const policyFromEnv = () => ["all", "admins", "optional"].includes(env.MFA_POLICY?.trim() ?? "");
    function policy(): views.MfaPolicy {
        const value = policyFromEnv() ? env.MFA_POLICY!.trim() : db.getSetting("mfa.policy");
        return value === "admins" || value === "optional" ? value : "all";
    }
    const mfaRequired = (user: User) => policy() === "all" || (policy() === "admins" && user.role !== "member");

    function methods(user: User) {
        const mfa = db.getMfa(user.id);
        return { mfa, hasTotp: !!mfa.totp_secret, hasEmail: !!mfa.email_enabled_at };
    }
    const enrolled = (user: User) => { const m = methods(user); return m.hasTotp || m.hasEmail; };

    /** Reads the session cookie; returns nothing unless the session's stage is one of `allowed`. */
    function loadSession(cookieHeader: string | undefined, allowed: SessionStage[] = ["full"]): Locals {
        const token = parseCookies(cookieHeader)[SESSION_COOKIE];
        if (!token) return {};
        const session = db.getSession(token);
        if (!session) return {};
        const user = db.getUser(session.user_id);
        if (!user || user.status !== "active") return {};
        const stage: SessionStage = session.stage === "full" && mfaRequired(user) && !enrolled(user) ? "enroll" : session.stage;
        if (!allowed.includes(stage)) return { stage };
        if (Date.now() - session.last_seen_at > 60_000) db.touchSession(session.id_hash);
        return { user, session, sessionToken: token, stage };
    }

    /** Where a session that is part-way through signing in goes next. */
    function pendingPath(stage: SessionStage | undefined): string | undefined {
        return stage === "mfa" ? "/plus/2fa" : stage === "enroll" ? "/plus/2fa/setup" : undefined;
    }

    function notify(user: Pick<User, "email" | "name">, subject: string, text: string) {
        if (!mailer.configured()) return;
        mailer.sendMail({ to: user.email, subject: `TriliumPlus: ${subject}`, text: `Hi ${user.name},\n\n${text}\n\nIf this wasn't you, change your password and tell an administrator.\n` })
            .catch((error: unknown) => console.error("[gateway] could not send security email:", error));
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

    function setSessionCookie(res: Response, token: string, stage: SessionStage) {
        res.cookie(SESSION_COOKIE, token, { ...cookieOptions, maxAge: stage === "full" ? SESSION_MAX_AGE_MS : PENDING_MAX_AGE_MS });
    }

    /** Called once every sign-in step is done: records the browser, the sign-in and warms up the notes. */
    function signedIn(req: Request, res: Response, user: User, how: string): string {
        const firstSignIn = user.last_login_at === null;
        const device = db.seeDevice(parseCookies(req.headers.cookie)[DEVICE_COOKIE], user.id, req.get("user-agent") ?? null);
        res.cookie(DEVICE_COOKIE, device.token, { ...cookieOptions, maxAge: DEVICE_MAX_AGE_MS });
        db.markLogin(user.id);
        db.audit("sign-in", user, user, req.ip ?? null, how);
        if (device.isNew && !firstSignIn) {
            notify(user, "new sign-in", `Your account was signed in from a new browser (${req.get("user-agent") ?? "unknown"}) at IP address ${req.ip ?? "unknown"} on ${new Date().toUTCString()}.`);
        }
        // Warm up the user's notes while the browser follows the redirect.
        instances.ensure(user.id).catch((error: unknown) => console.error(`[gateway] could not start notes for user ${user.id}:`, error));
        return device.token;
    }

    /**
     * Starts a session after a password (or invite, or setup) check. Returns where to send the browser:
     * the second-factor page, the set-up page, or `next` when nothing else is due.
     */
    function startSession(req: Request, res: Response, user: User, next: string, how: string): string {
        res.clearCookie(PRE_COOKIE, cookieOptions);
        let stage: SessionStage = "full";
        if (enrolled(user)) {
            if (!db.isTrustedDevice(parseCookies(req.headers.cookie)[DEVICE_COOKIE], user.id)) stage = "mfa";
        } else if (mfaRequired(user)) {
            stage = "enroll";
        }
        const { token } = db.createSession(user.id, stage === "full" ? SESSION_MAX_AGE_MS : PENDING_MAX_AGE_MS, req.ip ?? null, req.get("user-agent") ?? null, stage);
        setSessionCookie(res, token, stage);
        if (stage === "full") {
            signedIn(req, res, user, enrolled(user) ? `${how}, remembered browser` : how);
            return next;
        }
        db.audit(stage === "mfa" ? "password-accepted" : "2fa-setup-required", user, user, req.ip ?? null, how);
        const target = stage === "mfa" ? "/plus/2fa" : "/plus/2fa/setup";
        return next === "/" ? target : `${target}?next=${encodeURIComponent(next)}`;
    }

    /** Swaps a pending session for a full one with a new token. */
    function completeSession(req: Request, res: Response, locals: Locals, how: string): string | undefined {
        const promoted = db.promoteSession(locals.session!.id_hash, "full", SESSION_MAX_AGE_MS);
        if (!promoted) return undefined;
        setSessionCookie(res, promoted.token, "full");
        locals.session = promoted.session;
        locals.sessionToken = promoted.token;
        locals.stage = "full";
        return signedIn(req, res, locals.user!, how);
    }

    function endSession(req: Request, res: Response) {
        const locals = loadSession(req.headers.cookie, ["full", "mfa", "enroll"]);
        if (locals.session) {
            db.deleteSessionByHash(locals.session.id_hash);
            db.audit("sign-out", locals.user!, locals.user!, req.ip ?? null);
        }
        res.clearCookie(SESSION_COOKIE, cookieOptions);
        for (const name of TRILIUM_COOKIES) res.clearCookie(name, { path: "/" });
    }

    const me = (req: Req): views.PageUser => ({ user: req.plus!.user!, csrf: req.plus!.session!.csrf });

    function requireStage(allowed: SessionStage[]) {
        return (req: Req, res: Response, next: NextFunction) => {
            const locals = loadSession(req.headers.cookie, allowed);
            if (!locals.user) {
                const pending = pendingPath(locals.stage);
                res.redirect(303, pending ?? `/plus/login?next=${encodeURIComponent(req.originalUrl)}`);
                return;
            }
            req.plus = locals;
            if (req.method === "POST" && !safeEqual(field(req, "_csrf"), locals.session!.csrf)) {
                res.status(403).send(views.messagePage("Form expired", "That form was out of date. Go back, reload the page and try again."));
                return;
            }
            next();
        };
    }

    function requireUser(req: Req, res: Response, next: NextFunction) {
        const locals = loadSession(req.headers.cookie);
        if (!locals.user) {
            const pending = pendingPath(locals.stage);
            res.redirect(303, pending ?? `/plus/login?next=${encodeURIComponent(req.originalUrl)}`);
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
        res.redirect(303, startSession(req, res, owner, "/plus/admin", "first-run setup"));
    });

    // Sign in and out.

    plus.get("/login", (req, res) => {
        if (db.countUsers() === 0) return res.redirect(303, "/plus/setup");
        const current = loadSession(req.headers.cookie);
        if (current.user) return res.redirect(303, safeNext(req.query.next));
        if (pendingPath(current.stage)) {
            // A half-finished sign-in is dropped when the person comes back to the sign-in page.
            endSession(req, res);
        }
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
        res.redirect(303, startSession(req, res, user, next, "password"));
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
                return res.redirect(303, startSession(req, res, user, "/", "invite"));
            }

            const user = token.user_id !== null ? db.getUser(token.user_id) : undefined;
            if (!user || !db.useToken(token.id_hash)) return res.status(410).send(views.messagePage("Link expired", "This link has expired or was already used."));
            db.setPasswordHash(user.id, hash);
            db.deleteSessionsForUser(user.id);
            db.audit("password-reset-completed", user, user, req.ip ?? null);
            notify(user, "password changed", "Your password was changed with a reset link.");
            res.redirect(303, "/plus/login?reset=1");
        });
    }


    // Second factor: the challenge after a password, and setting methods up.

    function mfaSummary(user: User): views.MfaSummary {
        const m = methods(user);
        return {
            hasTotp: m.hasTotp, hasEmail: m.hasEmail, emailReady: mailer.configured(),
            recoveryLeft: db.recoveryCodesLeft(user.id), trustedDevices: db.countTrustedDevices(user.id), required: mfaRequired(user)
        };
    }

    /** Emails a sign-in code tied to this session. Returns an error message, or undefined once sent. */
    async function sendEmailCode(req: Req, purpose: "sign-in" | "enroll"): Promise<string | undefined> {
        const { user, session } = req.plus!;
        if (!mailer.configured()) return "Email isn't set up on this server.";
        const last = db.getEmailCode(session!.id_hash, purpose);
        if (last && Date.now() - last.created_at < EMAIL_CODE_GAP_MS) return "A code was just sent. Wait a minute before asking for another.";
        if (db.emailCodesSentSince(user!.id, Date.now() - 60 * 60_000) >= EMAIL_CODES_PER_HOUR) return "Too many codes were sent in the last hour. Use another method or try again later.";
        const code = sixDigitCode();
        db.setEmailCode(session!.id_hash, purpose, user!.id, hashToken(code), EMAIL_CODE_TTL_MS);
        try {
            await mailer.sendMail({
                to: user!.email,
                subject: `TriliumPlus code: ${code}`,
                text: `Hi ${user!.name},\n\nYour TriliumPlus ${purpose === "sign-in" ? "sign-in" : "confirmation"} code is ${code}. It works for 10 minutes.\n\nIf you didn't try to sign in, someone may know your password: change it and tell an administrator.\n`
            });
        } catch (error) {
            db.deleteEmailCode(session!.id_hash, purpose);
            console.error("[gateway] could not send code:", error);
            db.audit("email-failed", user!, user!, req.ip ?? null, error instanceof Error ? error.message.slice(0, 200) : "send failed");
            return "The email couldn't be sent. Try again, or use another method.";
        }
        db.audit("email-code-sent", user!, user!, req.ip ?? null, purpose);
        return undefined;
    }

    function checkEmailCode(sessionHash: string, purpose: string, code: string): boolean {
        const stored = db.getEmailCode(sessionHash, purpose);
        if (!stored || stored.expires_at <= Date.now() || stored.attempts >= EMAIL_CODE_TRIES) return false;
        db.countEmailCodeAttempt(sessionHash, purpose);
        const ok = /^\d{6}$/.test(code.trim()) && safeEqual(hashToken(code.trim()), stored.code_hash);
        if (ok) db.deleteEmailCode(sessionHash, purpose);
        return ok;
    }

    const challengeView = (req: Req, extra: Partial<views.ChallengeView> = {}): views.ChallengeView => {
        const user = req.plus!.user!;
        const m = methods(user);
        return {
            csrf: req.plus!.session!.csrf, email: user.email, next: safeNext(req.query.next ?? field(req, "next")),
            hasTotp: m.hasTotp, hasEmail: m.hasEmail, emailReady: mailer.configured(),
            emailSent: !!db.getEmailCode(req.plus!.session!.id_hash, "sign-in"), ...extra
        };
    };

    plus.get("/2fa", requireStage(["mfa"]), (req: Req, res) => {
        res.send(views.challengePage(challengeView(req)));
    });

    plus.post("/2fa/email", requireStage(["mfa"]), async (req: Req, res) => {
        if (!methods(req.plus!.user!).hasEmail) return res.status(400).send(views.challengePage(challengeView(req, { error: "Email codes aren't turned on for your account." })));
        const error = await sendEmailCode(req, "sign-in");
        res.status(error ? 429 : 200).send(views.challengePage(challengeView(req, { error, emailSent: !error || undefined })));
    });

    plus.post("/2fa", requireStage(["mfa"]), async (req: Req, res) => {
        const locals = req.plus!;
        const user = locals.user!;
        const { mfa, hasTotp, hasEmail } = methods(user);
        const method = field(req, "method"), code = field(req, "code");
        const next = safeNext(field(req, "next"));
        let how: string | undefined;

        if (method === "totp" && hasTotp) {
            const step = matchTotp(box.open(mfa.totp_secret!), code, mfa.totp_last_step);
            if (step !== null && db.useTotpStep(user.id, step)) how = "authenticator app";
        } else if (method === "email" && hasEmail) {
            if (checkEmailCode(locals.session!.id_hash, "sign-in", code)) how = "email code";
        } else if (method === "recovery") {
            if (db.useRecoveryCode(user.id, hashToken(normalizeRecoveryCode(code)))) how = "recovery code";
        }

        if (!how) {
            const failures = db.countMfaFailure(locals.session!.id_hash);
            db.audit("2fa-failed", user, user, req.ip ?? null, method);
            if (failures >= MFA_FAILURES_ALLOWED) {
                endSession(req, res);
                loginLimiter.fail(req.ip ?? "", user.email);
                return res.status(429).send(views.messagePage("Too many tries", "That was too many wrong codes. Sign in again to get a fresh start."));
            }
            return res.status(401).send(views.challengePage(challengeView(req, { error: "That code didn't work. Check it and try again." })));
        }

        const deviceToken = completeSession(req, res, locals, how);
        if (deviceToken && field(req, "remember") === "1") db.trustDevice(deviceToken, user.id, Date.now() + TRUST_DEVICE_MS);
        if (how === "recovery code") {
            const left = db.recoveryCodesLeft(user.id);
            notify(user, "recovery code used", `A recovery code was used to sign in. ${left} codes are left.`);
            return res.redirect(303, `/plus/account?ok=recovery&left=${left}`);
        }
        res.redirect(303, next);
    });

    function enrollView(req: Req, extra: Partial<views.EnrollView> = {}): views.EnrollView {
        const locals = req.plus!;
        const user = locals.user!;
        let sealed = db.getPendingTotp(locals.session!.id_hash);
        if (!sealed) {
            const host = (config.publicUrl ? new URL(config.publicUrl).host : req.get("host")) ?? "TriliumPlus";
            sealed = box.seal(newTotpSecret(`TriliumPlus (${host})`, user.email).url);
            db.setPendingTotp(locals.session!.id_hash, sealed);
        }
        const url = box.open(sealed);
        const secret = new URL(url).searchParams.get("secret") ?? "";
        const m = methods(user);
        return {
            csrf: locals.session!.csrf, email: user.email, required: mfaRequired(user) && !enrolled(user),
            totpQr: qrSvg(url), totpSecret: secret, emailReady: mailer.configured(),
            emailSent: !!db.getEmailCode(locals.session!.id_hash, "enroll"), hasTotp: m.hasTotp, hasEmail: m.hasEmail, next: safeNext(req.query.next),
            me: locals.stage === "full" ? me(req) : undefined, ...extra
        };
    }

    /** After a method is turned on: finish a pending sign-in and show recovery codes if the account has none. */
    function enrolledResponse(req: Req, res: Response, what: string) {
        const locals = req.plus!;
        const user = locals.user!;
        db.audit("2fa-enabled", user, user, req.ip ?? null, what);
        notify(user, "two-step sign-in changed", `${what} was turned on for your account.`);
        if (locals.stage !== "full") completeSession(req, res, locals, `set up ${what}`);
        const next = safeNext(req.query.next);
        if (db.recoveryCodesLeft(user.id) > 0) return res.redirect(303, locals.stage === "full" && next === "/" ? "/plus/account?ok=2fa" : next);
        const codes = newRecoveryCodes();
        db.replaceRecoveryCodes(user.id, codes.map((c) => hashToken(normalizeRecoveryCode(c))));
        res.send(views.recoveryCodesPage(codes, next === "/" ? "/" : next, locals.stage === "full" ? me(req) : undefined));
    }

    plus.get("/2fa/setup", requireStage(["enroll", "full"]), (req: Req, res) => {
        res.send(views.enrollPage(enrollView(req)));
    });

    plus.post("/2fa/setup/totp", requireStage(["enroll", "full"]), (req: Req, res) => {
        const locals = req.plus!;
        const sealed = db.getPendingTotp(locals.session!.id_hash);
        const secret = sealed ? new URL(box.open(sealed)).searchParams.get("secret") : null;
        const step = secret ? matchTotp(secret, field(req, "code"), null) : null;
        if (!secret || step === null) {
            return res.status(400).send(views.enrollPage(enrollView(req, { error: "That code didn't match. Check the time on your phone is right, then try the newest code." })));
        }
        db.setTotp(locals.user!.id, box.seal(secret), step);
        db.deletePendingTotp(locals.session!.id_hash);
        enrolledResponse(req, res, "Authenticator app");
    });

    plus.post("/2fa/setup/email/send", requireStage(["enroll", "full"]), async (req: Req, res) => {
        const error = await sendEmailCode(req, "enroll");
        res.status(error ? 429 : 200).send(views.enrollPage(enrollView(req, { error, emailSent: !error || undefined })));
    });

    plus.post("/2fa/setup/email", requireStage(["enroll", "full"]), (req: Req, res) => {
        if (!checkEmailCode(req.plus!.session!.id_hash, "enroll", field(req, "code"))) {
            return res.status(400).send(views.enrollPage(enrollView(req, { error: "That code didn't work. Send a new one and try again." })));
        }
        db.setEmailMfa(req.plus!.user!.id, true);
        enrolledResponse(req, res, "Email codes");
    });

    plus.post("/account/2fa/:what/remove", requireUser, async (req: Req, res) => {
        const user = req.plus!.user!;
        const what = String(req.params.what);
        const summary = mfaSummary(user);
        const fail = (message: string) => res.status(400).send(views.accountPage(me(req), db.listSessions(user.id), req.plus!.session!.id_hash, summary, { error: message }));
        if (what !== "totp" && what !== "email") return fail("Unknown method.");
        if (!(await verifyPassword(field(req, "current"), user.password_hash))) return fail("Your password is not right.");
        const count = (summary.hasTotp ? 1 : 0) + (summary.hasEmail ? 1 : 0);
        if (summary.required && count <= 1) return fail("Your organization requires two-step sign-in, so keep at least one method.");
        if (what === "totp") db.setTotp(user.id, null, null);
        else db.setEmailMfa(user.id, false);
        if (count <= 1) db.resetMfa(user.id);
        const label = what === "totp" ? "Authenticator app" : "Email codes";
        db.audit("2fa-removed", user, user, req.ip ?? null, label);
        notify(user, "two-step sign-in changed", `${label} was turned off for your account.`);
        res.redirect(303, "/plus/account?ok=2fa-removed");
    });

    plus.post("/account/2fa/recovery", requireUser, (req: Req, res) => {
        const user = req.plus!.user!;
        if (!enrolled(user)) return res.redirect(303, "/plus/account");
        const codes = newRecoveryCodes();
        db.replaceRecoveryCodes(user.id, codes.map((c) => hashToken(normalizeRecoveryCode(c))));
        db.audit("recovery-codes-replaced", user, user, req.ip ?? null);
        notify(user, "new recovery codes", "New recovery codes were made for your account; the old ones no longer work.");
        res.send(views.recoveryCodesPage(codes, "/plus/account", me(req)));
    });

    plus.post("/account/2fa/forget-browsers", requireUser, (req: Req, res) => {
        db.forgetTrustedDevices(req.plus!.user!.id);
        db.audit("trusted-browsers-forgotten", req.plus!.user!, req.plus!.user!, req.ip ?? null);
        res.redirect(303, "/plus/account?ok=browsers");
    });

    // The signed-in user's own account.

    const ACCOUNT_MESSAGES: Record<string, string> = {
        password: "Password changed.",
        others: "Signed out on your other browsers.",
        "2fa": "Two-step sign-in is on.",
        "2fa-removed": "That method was turned off.",
        browsers: "Every browser will ask for a code next time."
    };

    plus.get("/account", requireUser, (req: Req, res) => {
        const ok = req.query.ok === "recovery"
            ? `You signed in with a recovery code. ${Number(req.query.left) || 0} are left; make new ones below if you're running low.`
            : ACCOUNT_MESSAGES[String(req.query.ok)];
        res.send(views.accountPage(me(req), db.listSessions(req.plus!.user!.id), req.plus!.session!.id_hash, mfaSummary(req.plus!.user!), { ok }));
    });

    plus.post("/account/password", requireUser, async (req: Req, res) => {
        const user = req.plus!.user!;
        const password = field(req, "password");
        const fail = (message: string) => res.status(400).send(views.accountPage(me(req), db.listSessions(user.id), req.plus!.session!.id_hash, mfaSummary(user), { error: message }));
        if (!(await verifyPassword(field(req, "current"), user.password_hash))) return fail("Your current password is not right.");
        const problem = passwordProblem(password, user.email);
        if (problem) return fail(problem);
        if (password !== field(req, "confirm")) return fail("The new passwords don't match.");
        db.setPasswordHash(user.id, await hashPassword(password));
        db.deleteSessionsForUser(user.id, req.plus!.session!.id_hash);
        db.audit("password-changed", user, user, req.ip ?? null);
        notify(user, "password changed", "Your password was changed from the account page.");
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
        const users = db.listUsers();
        const mfa = new Map(users.map((u) => { const m = methods(u); return [u.id, { totp: m.hasTotp, email: m.hasEmail }]; }));
        return views.adminPage({ me: me(req), users, invites: db.listPendingInvites(), running, mfa, maxUsers: config.maxUsers, flash });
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

    /** Sends a one-time link by email when the server can; the admin page shows the link either way. */
    async function emailLink(req: Req, to: string, subject: string, text: string): Promise<boolean> {
        if (!mailer.configured()) return false;
        try {
            await mailer.sendMail({ to, subject: `TriliumPlus: ${subject}`, text });
            return true;
        } catch (error) {
            console.error("[gateway] could not email link:", error);
            db.audit("email-failed", req.plus!.user!, { id: 0, email: to }, req.ip ?? null, error instanceof Error ? error.message.slice(0, 200) : "send failed");
            return false;
        }
    }

    plus.post("/admin/invites", requireAdmin, async (req: Req, res) => {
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
        const link = `${baseUrl(req)}/plus/invite/${token}`;
        const emailed = await emailLink(req, email, "you're invited", `${actor.name} invited you to TriliumPlus, your organization's private notes.\n\nCreate your account here within 72 hours:\n${link}\n`);
        res.send(adminView(req, { ok: `Invite created for ${email}. It expires in 72 hours.`, link, linkLabel: `Invite link for ${email}`, emailed }));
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

    plus.post("/admin/users/:id/reset-password", requireAdmin, async (req: Req, res) => {
        const user = target(req, res);
        if (!user) return;
        const token = db.createToken("reset", user.email, user.role, user.id, req.plus!.user!.id, RESET_TTL_MS);
        db.audit("password-reset-created", req.plus!.user!, user, req.ip ?? null);
        const link = `${baseUrl(req)}/plus/reset/${token}`;
        const emailed = await emailLink(req, user.email, "reset your password", `Hi ${user.name},\n\nAn administrator made a link for you to choose a new password. It works once, within 24 hours:\n${link}\n\nYour current password keeps working until you use it.\n`);
        res.send(adminView(req, { ok: `Reset link created for ${user.email}. It expires in 24 hours; their current password keeps working until they use it.`, link, linkLabel: `Password reset link for ${user.email}`, emailed }));
    });

    plus.post("/admin/users/:id/reset-2fa", requireAdmin, async (req: Req, res) => {
        const user = target(req, res);
        if (!user) return;
        db.resetMfa(user.id);
        db.deleteSessionsForUser(user.id);
        db.audit("2fa-reset", req.plus!.user!, user, req.ip ?? null);
        notify(user, "two-step sign-in reset", "An administrator reset your two-step sign-in. You'll set it up again the next time you sign in.");
        res.send(adminView(req, { ok: `Two-step sign-in for ${user.email} was reset and they were signed out. They'll set it up again at their next sign-in.` }));
    });

    // Organization settings: owner only.

    function requireOwner(req: Req, res: Response, next: NextFunction) {
        requireUser(req, res, () => {
            if (req.plus!.user!.role !== "owner") {
                res.status(403).send(views.messagePage("Owner only", "Only the main administrator can change organization settings.", me(req)));
                return;
            }
            next();
        });
    }

    function settingsView(req: Req, flash?: views.SettingsView["flash"]): string {
        const fromEnv = Object.fromEntries((Object.keys(SMTP_ENV) as SmtpField[]).map((f) => [f, mailer.fromEnv(f)])) as Record<SmtpField, boolean>;
        const smtp = mailer.settings();
        return views.settingsPage({
            me: me(req), policy: policy(), policyFromEnv: policyFromEnv(), smtp: { ...smtp, password: "" }, fromEnv,
            passwordSaved: !!smtp.password, flash
        });
    }

    plus.get("/admin/settings", requireOwner, (req: Req, res) => {
        res.send(settingsView(req));
    });

    plus.post("/admin/settings/policy", requireOwner, (req: Req, res) => {
        const value = field(req, "policy");
        if (policyFromEnv()) return res.status(409).send(settingsView(req, { error: "The policy is set by MFA_POLICY on the server." }));
        if (!(value in views.POLICY_LABELS)) return res.status(400).send(settingsView(req, { error: "Pick a policy." }));
        db.setSetting("mfa.policy", value);
        db.audit("2fa-policy-changed", req.plus!.user!, null, req.ip ?? null, value);
        res.send(settingsView(req, { ok: `Two-step sign-in: ${views.POLICY_LABELS[value as views.MfaPolicy].toLowerCase()}.` }));
    });

    plus.post("/admin/settings/email", requireOwner, (req: Req, res) => {
        const port = field(req, "port").trim();
        if (port && !/^\d{1,5}$/.test(port)) return res.status(400).send(settingsView(req, { error: "The port must be a number." }));
        const security = field(req, "security");
        if (security && !["starttls", "tls", "none"].includes(security)) return res.status(400).send(settingsView(req, { error: "Pick a security option." }));
        mailer.save({ host: field(req, "host"), port, security, user: field(req, "user"), password: field(req, "password"), from: field(req, "from") });
        db.audit("email-settings-changed", req.plus!.user!, null, req.ip ?? null);
        res.send(settingsView(req, { ok: mailer.configured() ? "Email settings saved. Send a test email to check them." : "Saved. Email stays off until the server and from address are filled in." }));
    });

    plus.post("/admin/settings/email/test", requireOwner, async (req: Req, res) => {
        const user = req.plus!.user!;
        if (!mailer.configured()) return res.status(400).send(settingsView(req, { error: "Fill in the server and from address first." }));
        try {
            await mailer.sendMail({ to: user.email, subject: "TriliumPlus: test email", text: `Hi ${user.name},\n\nThis test email shows TriliumPlus can send sign-in codes and invites.\n` });
            db.audit("email-test-sent", user, user, req.ip ?? null);
            res.send(settingsView(req, { ok: `Test email sent to ${user.email}. Check your inbox and spam folder.` }));
        } catch (error) {
            db.audit("email-failed", user, user, req.ip ?? null, error instanceof Error ? error.message.slice(0, 200) : "send failed");
            res.status(502).send(settingsView(req, { error: `The email server refused or didn't answer: ${error instanceof Error ? error.message.slice(0, 300) : "unknown error"}` }));
        }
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
        if (!loadSession(req.headers.cookie, ["full", "mfa", "enroll"]).user) return res.redirect(303, "/plus/login");
        res.status(404).send(views.messagePage("Not found", "There is no page at this address."));
    });

    // Everything else belongs to the signed-in user's own Trilium. Without a session, every request,
    // page or API call alike, is sent to the sign-in screen and never reaches an instance.
    app.use((req, res) => {
        const { user, stage } = loadSession(req.headers.cookie);
        if (!user) {
            if (db.countUsers() === 0) return res.redirect(303, "/plus/setup");
            const pending = pendingPath(stage);
            if (pending) return res.redirect(303, pending);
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

    const initialAdmin = createInitialAdmin(db, env);

    const pruner = setInterval(() => db.prune(), 60 * 60 * 1000);
    pruner.unref();
    instances.startSweeper();
    usage.start();

    return {
        app, server, db, instances, usage, mailer, box, initialAdmin,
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
