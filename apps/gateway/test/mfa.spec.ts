import { mkdtempSync, rmSync } from "node:fs";
import type net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { createGateway, type Gateway } from "../src/app.ts";
import { loadConfig } from "../src/config.ts";
import type { MailMessage, SmtpSettings } from "../src/mailer.ts";
import { totpCode } from "../src/totp.ts";
import { Client } from "./helpers.ts";

const FAKE_TRILIUM = path.join(path.dirname(fileURLToPath(import.meta.url)), "fake-trilium.mjs");
const OWNER = { name: "Olivia Owner", email: "owner@example.org", password: "correct-horse-battery" };
const STEP = 30_000;

let dataDir: string;
let gateway: Gateway;
let base: string;
let sent: { settings: SmtpSettings; message: MailMessage }[];
let failSending: boolean;

async function start(env: Record<string, string> = {}) {
    gateway = createGateway(loadConfig({ DATA_DIR: dataDir, TRILIUM_SERVER_MAIN: FAKE_TRILIUM, INSTANCE_START_TIMEOUT: "20" }), {
        env,
        sendMail: async (settings, message) => {
            if (failSending) throw new Error("connection refused");
            sent.push({ settings, message });
        }
    });
    await new Promise<void>((resolve) => gateway.server.listen(0, "127.0.0.1", resolve));
    base = `http://127.0.0.1:${(gateway.server.address() as net.AddressInfo).port}`;
}

beforeEach(async () => {
    dataDir = mkdtempSync(path.join(tmpdir(), "tplus-mfa-"));
    sent = [];
    failSending = false;
    await start();
});

afterEach(async () => {
    await gateway.close();
    rmSync(dataDir, { recursive: true, force: true });
});

const lastCode = () => /code is (\d{6})/.exec(sent.at(-1)?.message.text ?? "")?.[1] ?? "";

/** Creates the owner, who must set up a second factor first, and turns on the authenticator. */
async function ownerWithAuthenticator(): Promise<{ owner: Client; secret: string; codes: string[] }> {
    const owner = new Client(base);
    const res = await owner.submit("/plus/setup", "/plus/setup", { ...OWNER, confirm: OWNER.password });
    expect(res.headers.get("location")).toBe("/plus/2fa/setup?next=%2Fplus%2Fadmin");
    const page = await (await owner.get("/plus/2fa/setup?next=%2Fplus%2Fadmin")).text();
    const secret = (/<code class="link" style="font-size:15px">([^<]+)<\/code>/.exec(page)?.[1] ?? "").replace(/\s+/g, "");
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(page).toContain("<svg");
    expect(page).toContain('action="/plus/2fa/setup/totp?next=%2Fplus%2Fadmin"');
    const done = await owner.submit("/plus/2fa/setup?next=%2Fplus%2Fadmin", "/plus/2fa/setup/totp?next=%2Fplus%2Fadmin", { code: totpCode(secret) });
    const html = await done.text();
    const codes = [...html.matchAll(/<span>([a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})<\/span>/g)].map((m) => m[1]);
    expect(codes).toHaveLength(10);
    expect(html).toContain('href="/plus/admin"');
    return { owner, secret, codes };
}

async function signInPassword(email = OWNER.email, password = OWNER.password, client = new Client(base)) {
    const res = await client.submit("/plus/login", "/plus/login", { email, password });
    return { client, res };
}

async function setUpEmail(owner: Client) {
    const res = await owner.submit("/plus/admin/settings", "/plus/admin/settings/email", {
        host: "smtp.example.org", port: "587", security: "starttls", user: "mailer", password: "smtp-secret", from: "Notes <notes@example.org>"
    });
    expect(res.status).toBe(200);
}

describe("two-step sign-in, required for everyone by default", () => {
    it("makes the first administrator set up a second factor before reaching notes or admin", async () => {
        const owner = new Client(base);
        await owner.submit("/plus/setup", "/plus/setup", { ...OWNER, confirm: OWNER.password });
        expect((await owner.get("/")).headers.get("location")).toBe("/plus/2fa/setup");
        expect((await owner.get("/plus/admin")).headers.get("location")).toBe("/plus/2fa/setup");
        const wrong = await owner.submit("/plus/2fa/setup", "/plus/2fa/setup/totp", { code: "000000" });
        expect(wrong.status).toBe(400);
    });

    it("asks for the authenticator code after the password, refuses a reused code, and lets the user in", async () => {
        const { secret } = await ownerWithAuthenticator();
        const { client, res } = await signInPassword();
        expect(res.headers.get("location")).toBe("/plus/2fa");
        expect((await client.get("/api/x", "application/json")).headers.get("location")).toBe("/plus/2fa");

        // The enrollment used the current step, so the same code is refused.
        const reused = await client.submit("/plus/2fa", "/plus/2fa", { method: "totp", code: totpCode(secret) });
        expect(reused.status).toBe(401);
        const ok = await client.submit("/plus/2fa", "/plus/2fa", { method: "totp", code: totpCode(secret, Date.now() + STEP) });
        expect(ok.status).toBe(303);
        expect((await client.get("/api/x", "application/json")).status).toBe(200);
        expect(gateway.db.listAudit().some((e) => e.action === "sign-in" && e.detail === "authenticator app")).toBe(true);
    });

    it("signs the person out after 5 wrong codes", async () => {
        await ownerWithAuthenticator();
        const { client } = await signInPassword();
        for (let i = 0; i < 4; i++) expect((await client.submit("/plus/2fa", "/plus/2fa", { method: "totp", code: "111111" })).status).toBe(401);
        const last = await client.submit("/plus/2fa", "/plus/2fa", { method: "totp", code: "111111" });
        expect(last.status).toBe(429);
        expect((await client.get("/plus/2fa")).headers.get("location")).toMatch(/^\/plus\/login/);
    });

    it("accepts each recovery code once", async () => {
        const { codes } = await ownerWithAuthenticator();
        const first = await signInPassword();
        const used = await first.client.submit("/plus/2fa", "/plus/2fa", { method: "recovery", code: codes[0].toUpperCase().replaceAll("-", " ") });
        expect(used.headers.get("location")).toBe("/plus/account?ok=recovery&left=9");

        const second = await signInPassword();
        expect((await second.client.submit("/plus/2fa", "/plus/2fa", { method: "recovery", code: codes[0] })).status).toBe(401);
    });

    it("remembers a browser for 30 days when asked, until the user forgets it", async () => {
        const { secret } = await ownerWithAuthenticator();
        const { client } = await signInPassword();
        await client.submit("/plus/2fa", "/plus/2fa", { method: "totp", code: totpCode(secret, Date.now() + STEP), remember: "1" });
        await client.request("/plus/logout", { method: "POST", form: { _csrf: "" } });
        client.cookies.delete("tplus_sid");

        const again = await signInPassword(OWNER.email, OWNER.password, client);
        expect(again.res.headers.get("location")).toBe("/");

        await client.submit("/plus/account", "/plus/account/2fa/forget-browsers", {});
        client.cookies.delete("tplus_sid");
        const third = await signInPassword(OWNER.email, OWNER.password, client);
        expect(third.res.headers.get("location")).toBe("/plus/2fa");
    });

    it("won't remove the only method while it's required, but will when the policy is optional", async () => {
        const { owner } = await ownerWithAuthenticator();
        const refused = await owner.submit("/plus/account", "/plus/account/2fa/totp/remove", { current: OWNER.password });
        expect(refused.status).toBe(400);
        expect(await refused.text()).toContain("keep at least one method");

        await owner.submit("/plus/admin/settings", "/plus/admin/settings/policy", { policy: "optional" });
        const removed = await owner.submit("/plus/account", "/plus/account/2fa/totp/remove", { current: OWNER.password });
        expect(removed.headers.get("location")).toBe("/plus/account?ok=2fa-removed");
        expect(gateway.db.getMfa(1).totp_secret).toBeNull();
        expect(gateway.db.recoveryCodesLeft(1)).toBe(0);
    });
});

describe("email server and email codes", () => {
    it("saves wizard settings with the password encrypted, and sends a test email", async () => {
        const { owner } = await ownerWithAuthenticator();
        await setUpEmail(owner);
        const stored = gateway.db.getSetting("smtp.password") ?? "";
        expect(stored).not.toContain("smtp-secret");
        expect(gateway.mailer.settings().password).toBe("smtp-secret");

        const test = await owner.submit("/plus/admin/settings", "/plus/admin/settings/email/test", {});
        expect(test.status).toBe(200);
        expect(sent.at(-1)?.message.to).toBe(OWNER.email);
        expect(sent.at(-1)?.settings).toMatchObject({ host: "smtp.example.org", port: 587, security: "starttls", user: "mailer" });

        failSending = true;
        const failed = await owner.submit("/plus/admin/settings", "/plus/admin/settings/email/test", {});
        expect(failed.status).toBe(502);
        expect(await failed.text()).toContain("connection refused");
    });

    it("shows environment-provided settings read-only and lets them win", async () => {
        await gateway.close();
        await start({ SMTP_HOST: "mail.internal", SMTP_FROM: "it@example.org", MFA_POLICY: "optional" });
        const owner = new Client(base);
        await owner.submit("/plus/setup", "/plus/setup", { ...OWNER, confirm: OWNER.password });
        const page = await (await owner.get("/plus/admin/settings")).text();
        expect(page).toContain("set by SMTP_HOST");
        expect(page).toContain("Set by MFA_POLICY");
        await owner.submit("/plus/admin/settings", "/plus/admin/settings/email", { host: "other.example.org", from: "x@example.org" });
        expect(gateway.mailer.settings()).toMatchObject({ host: "mail.internal", from: "it@example.org" });
    });

    it("emails invites, then lets a member set up and sign in with email codes", async () => {
        const { owner } = await ownerWithAuthenticator();
        await setUpEmail(owner);
        const html = await (await owner.submit("/plus/admin", "/plus/admin/invites", { email: "member@example.org", role: "member" })).text();
        expect(html).toContain("We emailed this link");
        const invitePath = new URL(/https?:\/\/\S+\/plus\/invite\/[A-Za-z0-9_-]+/.exec(sent.at(-1)?.message.text ?? "")![0]).pathname;

        const member = new Client(base);
        const joined = await member.submit(invitePath, invitePath, { name: "Max", password: "plum-river-lantern-42", confirm: "plum-river-lantern-42" });
        expect(joined.headers.get("location")).toBe("/plus/2fa/setup");
        await member.submit("/plus/2fa/setup", "/plus/2fa/setup/email/send", {});
        expect(sent.at(-1)?.message.to).toBe("member@example.org");
        const tooSoon = await member.submit("/plus/2fa/setup", "/plus/2fa/setup/email/send", {});
        expect(tooSoon.status).toBe(429);
        const enrolled = await member.submit("/plus/2fa/setup", "/plus/2fa/setup/email", { code: lastCode() });
        expect(enrolled.status).toBe(200);
        expect(await enrolled.text()).toContain("Save your recovery codes");

        const { client } = await signInPassword("member@example.org", "plum-river-lantern-42");
        await client.submit("/plus/2fa", "/plus/2fa/email", {});
        const ok = await client.submit("/plus/2fa", "/plus/2fa", { method: "email", code: lastCode() });
        expect(ok.status).toBe(303);
        expect((await client.get("/api/x", "application/json")).status).toBe(200);
    });

    it("sends a notice when an account is used from a new browser", async () => {
        const { owner, secret } = await ownerWithAuthenticator();
        await setUpEmail(owner);
        const { client } = await signInPassword();
        await client.submit("/plus/2fa", "/plus/2fa", { method: "totp", code: totpCode(secret, Date.now() + STEP) });
        expect(sent.some((m) => m.message.subject === "TriliumPlus: new sign-in")).toBe(true);
    });
});

describe("installs set up by Virtualmin", () => {
    it("creates the administrator from INITIAL_ADMIN_* so nobody else can claim the setup page", async () => {
        await gateway.close();
        await start({ INITIAL_ADMIN_EMAIL: "it@example.org", INITIAL_ADMIN_PASSWORD: "virtualmin-made-this-24c", INITIAL_ADMIN_NAME: "IT Desk" });
        await gateway.initialAdmin;
        expect(gateway.db.getUserByEmail("it@example.org")).toMatchObject({ role: "owner", name: "IT Desk" });
        const visitor = new Client(base);
        expect((await visitor.get("/plus/setup")).headers.get("location")).toBe("/plus/login");
        const { res } = await signInPassword("it@example.org", "virtualmin-made-this-24c");
        expect(res.headers.get("location")).toBe("/plus/2fa/setup");
    });

    it("reads Virtualmin's encryption switches and any SECRET_KEY", async () => {
        await gateway.close();
        await start({ SMTP_HOST: "mail.example.org", SMTP_FROM: "n@example.org", SMTP_STARTTLS: "true", SMTP_FORCE_TLS: "true", SMTP_PORT: "465", SECRET_KEY: "a-48-character-random-value-from-virtualmin-xyz1" });
        expect(gateway.mailer.settings()).toMatchObject({ security: "tls", port: 465 });
        expect(gateway.mailer.fromEnv("security")).toBe(true);
        expect(gateway.box.open(gateway.box.seal("ok"))).toBe("ok");
    });

    it("leaves encryption to the wizard when the install's mail fields were left blank", async () => {
        await gateway.close();
        await start({ SMTP_HOST: "", SMTP_STARTTLS: "false", SMTP_FORCE_TLS: "false" });
        expect(gateway.mailer.fromEnv("security")).toBe(false);
        expect(gateway.mailer.configured()).toBe(false);
    });
});

describe("administrators and two-step sign-in", () => {
    it("can reset a member's second factor, which signs them out and makes them set it up again", async () => {
        const { owner } = await ownerWithAuthenticator();
        await owner.submit("/plus/admin/settings", "/plus/admin/settings/policy", { policy: "admins" });
        const invitePath = new URL(/<code class="link">([^<]+)<\/code>/.exec(await (await owner.submit("/plus/admin", "/plus/admin/invites", { email: "m@example.org", role: "member" })).text())![1]).pathname;
        const member = new Client(base);
        const joined = await member.submit(invitePath, invitePath, { name: "M", password: "plum-river-lantern-42", confirm: "plum-river-lantern-42" });
        // Members aren't required to under the "admins" policy.
        expect(joined.headers.get("location")).toBe("/");

        const page = await (await member.get("/plus/2fa/setup")).text();
        const secret = (/<code class="link" style="font-size:15px">([^<]+)<\/code>/.exec(page)?.[1] ?? "").replace(/\s+/g, "");
        await member.submit("/plus/2fa/setup", "/plus/2fa/setup/totp", { code: totpCode(secret) });
        expect(gateway.db.getMfa(2).totp_secret).not.toBeNull();
        expect(await (await owner.get("/plus/admin")).text()).toContain("2FA: app");

        await owner.submit("/plus/admin", "/plus/admin/users/2/reset-2fa", {});
        expect(gateway.db.getMfa(2).totp_secret).toBeNull();
        expect((await member.get("/api/x", "application/json")).status).toBe(303);

        await owner.submit("/plus/admin/settings", "/plus/admin/settings/policy", { policy: "all" });
        const { res } = await signInPassword("m@example.org", "plum-river-lantern-42");
        expect(res.headers.get("location")).toBe("/plus/2fa/setup");
    });

    it("keeps organization settings to the owner", async () => {
        const { owner } = await ownerWithAuthenticator();
        await owner.submit("/plus/admin/settings", "/plus/admin/settings/policy", { policy: "optional" });
        const invitePath = new URL(/<code class="link">([^<]+)<\/code>/.exec(await (await owner.submit("/plus/admin", "/plus/admin/invites", { email: "a@example.org", role: "admin" })).text())![1]).pathname;
        const admin = new Client(base);
        await admin.submit(invitePath, invitePath, { name: "A", password: "quiet-harbor-maple-77", confirm: "quiet-harbor-maple-77" });
        expect((await admin.get("/plus/admin/settings")).status).toBe(403);
    });
});
