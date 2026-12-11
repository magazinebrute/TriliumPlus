import { mkdtempSync, rmSync, existsSync, readdirSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { createGateway, type Gateway } from "../src/app.ts";
import { loadConfig } from "../src/config.ts";

const FAKE_TRILIUM = path.join(path.dirname(fileURLToPath(import.meta.url)), "fake-trilium.mjs");
const OWNER = { name: "Olivia Owner", email: "owner@example.org", password: "correct-horse-battery" };

class Client {
    cookies = new Map<string, string>();
    readonly base: string;
    constructor(base: string) {
        this.base = base;
    }

    async request(urlPath: string, init: RequestInit & { form?: Record<string, string> } = {}) {
        const headers = new Headers(init.headers);
        if (this.cookies.size) headers.set("cookie", [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; "));
        let body = init.body;
        if (init.form) {
            headers.set("content-type", "application/x-www-form-urlencoded");
            body = new URLSearchParams(init.form).toString();
        }
        const res = await fetch(this.base + urlPath, { ...init, headers, body, redirect: "manual" });
        for (const cookie of res.headers.getSetCookie()) {
            const [pair, ...attrs] = cookie.split(";");
            const [name, value] = [pair.slice(0, pair.indexOf("=")), pair.slice(pair.indexOf("=") + 1)];
            const expired = attrs.some((a) => /expires=thu, 01 jan 1970/i.test(a.trim()) || /max-age=0/i.test(a.trim()));
            if (expired || value === "") this.cookies.delete(name);
            else this.cookies.set(name, value);
        }
        return res;
    }

    get(urlPath: string, accept = "text/html") {
        return this.request(urlPath, { headers: { accept } });
    }

    /** Opens a page, reads its form token, then posts the form with it. */
    async submit(pagePath: string, action: string, form: Record<string, string>) {
        const page = await (await this.get(pagePath)).text();
        const csrf = /name="_csrf" value="([^"]+)"/.exec(page)?.[1] ?? "";
        return this.request(action, { method: "POST", form: { _csrf: csrf, ...form } });
    }
}

let dataDir: string;
let gateway: Gateway;
let base: string;

async function startGateway(env: Record<string, string> = {}) {
    gateway = createGateway(loadConfig({ DATA_DIR: dataDir, TRILIUM_SERVER_MAIN: FAKE_TRILIUM, INSTANCE_START_TIMEOUT: "20", ...env }));
    await new Promise<void>((resolve) => gateway.server.listen(0, "127.0.0.1", resolve));
    const address = gateway.server.address() as net.AddressInfo;
    base = `http://127.0.0.1:${address.port}`;
}

async function setupOwner(): Promise<Client> {
    const owner = new Client(base);
    const res = await owner.submit("/plus/setup", "/plus/setup", { ...OWNER, confirm: OWNER.password });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/plus/admin");
    return owner;
}

async function invite(admin: Client, email: string, role = "member"): Promise<string> {
    const html = await (await admin.submit("/plus/admin", "/plus/admin/invites", { email, role })).text();
    const link = /<code class="link">([^<]+)<\/code>/.exec(html)?.[1];
    expect(link, html.slice(0, 500)).toBeTruthy();
    return new URL(link!).pathname;
}

async function join(email: string, password = "plum-river-lantern-42", inviter: Client): Promise<Client> {
    const invitePath = await invite(inviter, email);
    const member = new Client(base);
    const res = await member.submit(invitePath, invitePath, { name: "Member", password, confirm: password });
    expect(res.status).toBe(303);
    return member;
}

beforeEach(async () => {
    dataDir = mkdtempSync(path.join(tmpdir(), "tplus-gw-"));
    await startGateway();
});

afterEach(async () => {
    await gateway.close();
    rmSync(dataDir, { recursive: true, force: true });
});

describe("first run", () => {
    it("sends everyone to owner setup until an owner exists", async () => {
        const visitor = new Client(base);
        const res = await visitor.get("/");
        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/plus/setup");
    });

    it("creates the owner once and refuses a second setup", async () => {
        await setupOwner();
        const stranger = new Client(base);
        const res = await stranger.submit("/plus/login", "/plus/setup", { name: "X", email: "x@example.org", password: "another-long-password", confirm: "another-long-password" });
        expect(res.headers.get("location")).toBe("/plus/login");
        expect(gateway.db.countUsers()).toBe(1);
    });

    it("rejects a setup post without the form token", async () => {
        const visitor = new Client(base);
        const res = await visitor.request("/plus/setup", { method: "POST", form: { ...OWNER, confirm: OWNER.password } });
        expect(res.status).toBe(403);
        expect(gateway.db.countUsers()).toBe(0);
    });

    it("rejects short passwords", async () => {
        const visitor = new Client(base);
        const res = await visitor.submit("/plus/setup", "/plus/setup", { ...OWNER, password: "short", confirm: "short" });
        expect(res.status).toBe(400);
        expect(await res.text()).toContain("at least 12 characters");
    });
});

describe("signing in", () => {
    beforeEach(async () => {
        await setupOwner();
    });

    it("keeps notes behind sign-in", async () => {
        const visitor = new Client(base);
        const page = await visitor.get("/some/page?x=1");
        expect(page.status).toBe(303);
        expect(page.headers.get("location")).toBe("/plus/login?next=%2Fsome%2Fpage%3Fx%3D1");
        const api = await visitor.get("/api/tree", "application/json");
        expect(api.status).toBe(303);
        expect(api.headers.get("location")).toBe("/plus/login?next=%2Fapi%2Ftree");
        const post = await visitor.request("/api/notes", { method: "POST", body: "{}" });
        expect(post.headers.get("location")).toBe("/plus/login");
    });

    it("sends signed-out visitors of share links, ETAPI and asset paths to sign-in too", async () => {
        const visitor = new Client(base);
        for (const p of ["/share/abc", "/etapi/notes", "/assets/v1/app.js", "/api/health-check", "/plus/nothing-here"]) {
            const res = await visitor.get(p);
            expect(res.status, p).toBe(303);
            expect(res.headers.get("location"), p).toMatch(/^\/plus\/login/);
        }
    });

    it("keeps Trilium's own sign-in, token and setup routes closed even when signed in", async () => {
        const user = new Client(base);
        await user.submit("/plus/login", "/plus/login", { email: OWNER.email, password: OWNER.password });
        for (const p of ["/etapi/app-info", "/ETAPI/notes", "//etapi/notes", "/%65tapi/notes", "/api/login/token", "/api/login/sync", "/api/clipper/handshake", "/api/setup/sync-seed", "/api/setup/restore/status", "/set-password", "/callback", "/authenticate"]) {
            const res = await user.get(p, "application/json");
            expect(res.status, p).toBe(404);
        }
        expect((await user.get("/api/setup/status", "application/json")).status).toBe(200);
    });

    it("signs in, returns to the page asked for, and reaches the user's own Trilium", async () => {
        const user = new Client(base);
        const res = await user.submit("/plus/login", "/plus/login", { email: OWNER.email, password: OWNER.password, next: "/api/notes/root" });
        expect(res.status).toBe(303);
        expect(res.headers.get("location")).toBe("/api/notes/root");

        const echo = await (await user.get("/api/notes/root", "application/json")).json() as Record<string, string>;
        expect(echo.path).toBe("/api/notes/root");
        expect(echo.dataDir).toBe(path.join(dataDir, "users", "1"));
        expect(echo.noAuth).toBe("true");
        expect(echo.host).toBe("127.0.0.1");
        expect(echo.cookie ?? "").not.toContain("tplus_");
        expect(echo.forwardedFor).toBe("127.0.0.1");
    });

    it("never redirects off-site after sign-in", async () => {
        const user = new Client(base);
        const res = await user.submit("/plus/login", "/plus/login", { email: OWNER.email, password: OWNER.password, next: "//evil.example/" });
        expect(res.headers.get("location")).toBe("/");
    });

    it("refuses a wrong password and locks the account after 10 failures", async () => {
        const user = new Client(base);
        for (let i = 0; i < 10; i++) {
            const res = await user.submit("/plus/login", "/plus/login", { email: OWNER.email, password: "wrong-password-here" });
            expect(res.status).toBe(401);
        }
        const locked = await user.submit("/plus/login", "/plus/login", { email: OWNER.email, password: OWNER.password });
        expect(locked.status).toBe(429);
        expect(gateway.db.listAudit().some((e) => e.action === "sign-in-blocked")).toBe(true);
    });

    it("signs out through Trilium's own logout and clears Trilium's cookies", async () => {
        const user = new Client(base);
        await user.submit("/plus/login", "/plus/login", { email: OWNER.email, password: OWNER.password });
        await user.get("/api/anything", "application/json");
        expect(user.cookies.get("trilium.sid")).toBe("from-instance");
        const res = await user.request("/logout", { method: "POST" });
        expect(res.headers.get("location")).toBe("/plus/login");
        expect(user.cookies.has("tplus_sid")).toBe(false);
        expect(user.cookies.has("trilium.sid")).toBe(false);
        expect((await user.get("/api/anything", "application/json")).status).toBe(303);
    });

    it("refuses WebSocket upgrades without a session and forwards them with one", async () => {
        const { port } = new URL(base);
        const handshake = (cookie?: string) => new Promise<string>((resolve) => {
            const socket = net.connect(Number(port), "127.0.0.1", () => {
                socket.write(`GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n${cookie ? `Cookie: ${cookie}\r\n` : ""}\r\n`);
            });
            let data = "";
            socket.on("data", (chunk) => {
                data += chunk.toString();
                if (data.includes("\r\n\r\n")) {
                    if (data.startsWith("HTTP/1.1 101")) socket.write("ping");
                    if (!data.startsWith("HTTP/1.1 101") || data.endsWith("ping")) {
                        socket.destroy();
                        resolve(data);
                    }
                }
            });
            socket.on("close", () => resolve(data));
        });
        expect(await handshake()).toMatch(/^HTTP\/1.1 401/);

        const user = new Client(base);
        await user.submit("/plus/login", "/plus/login", { email: OWNER.email, password: OWNER.password });
        const reply = await handshake(`tplus_sid=${user.cookies.get("tplus_sid")}`);
        expect(reply).toMatch(/^HTTP\/1.1 101/);
        expect(reply.endsWith("ping")).toBe(true);
    });
});

describe("organization admin", () => {
    let owner: Client;

    beforeEach(async () => {
        owner = await setupOwner();
    });

    it("invites a member who joins once, lands in their own notes, and can't open admin", async () => {
        const invitePath = await invite(owner, "member@example.org");
        const member = new Client(base);
        const joined = await member.submit(invitePath, invitePath, { name: "Max Member", password: "plum-river-lantern-42", confirm: "plum-river-lantern-42" });
        expect(joined.headers.get("location")).toBe("/");

        const echo = await (await member.get("/api/x", "application/json")).json() as Record<string, string>;
        expect(echo.dataDir).toBe(path.join(dataDir, "users", "2"));

        expect((await member.get("/plus/admin")).status).toBe(403);
        expect((await new Client(base).get(invitePath)).status).toBe(410);
    });

    it("lets only the owner invite administrators", async () => {
        const adminPath = await invite(owner, "admin@example.org", "admin");
        const admin = new Client(base);
        await admin.submit(adminPath, adminPath, { name: "Ada Admin", password: "quiet-harbor-maple-77", confirm: "quiet-harbor-maple-77" });
        expect((await admin.get("/plus/admin")).status).toBe(200);
        const res = await admin.submit("/plus/admin", "/plus/admin/invites", { email: "second-admin@example.org", role: "admin" });
        expect(res.status).toBe(403);
    });

    it("disabling a user signs them out and stops their notes", async () => {
        const member = await join("member@example.org", undefined, owner);
        await member.get("/api/x", "application/json");
        expect(gateway.instances.isRunning(2)).toBe(true);

        const res = await owner.submit("/plus/admin", "/plus/admin/users/2/disable", {});
        expect(res.status).toBe(200);
        expect(gateway.instances.isRunning(2)).toBe(false);
        expect((await member.get("/api/x", "application/json")).status).toBe(303);

        const again = new Client(base);
        const login = await again.submit("/plus/login", "/plus/login", { email: "member@example.org", password: "plum-river-lantern-42" });
        expect(login.status).toBe(401);
    });

    it("a reset link sets a new password and signs the user out everywhere", async () => {
        const member = await join("member@example.org", undefined, owner);
        const html = await (await owner.submit("/plus/admin", "/plus/admin/users/2/reset-password", {})).text();
        const resetPath = new URL(/<code class="link">([^<]+)<\/code>/.exec(html)![1]).pathname;

        const res = await new Client(base).submit(resetPath, resetPath, { password: "brand-new-password-1", confirm: "brand-new-password-1" });
        expect(res.headers.get("location")).toBe("/plus/login?reset=1");
        expect((await member.get("/api/x", "application/json")).status).toBe(303);

        const login = await new Client(base).submit("/plus/login", "/plus/login", { email: "member@example.org", password: "brand-new-password-1" });
        expect(login.status).toBe(303);
    });

    it("deletes a user only with the typed confirmation, moving their notes aside", async () => {
        const member = await join("member@example.org", undefined, owner);
        await member.get("/api/x", "application/json");

        const refused = await owner.submit("/plus/admin", "/plus/admin/users/2/delete", { confirm: "nope" });
        expect(refused.status).toBe(400);
        expect(gateway.db.getUser(2)).toBeDefined();

        const res = await owner.submit("/plus/admin", "/plus/admin/users/2/delete", { confirm: "member@example.org" });
        expect(res.status).toBe(200);
        expect(gateway.db.getUser(2)).toBeUndefined();
        expect(existsSync(path.join(dataDir, "users", "2"))).toBe(false);
        expect(readdirSync(path.join(dataDir, "deleted"))).toHaveLength(1);
    });

    it("never lets an admin change the owner or their own account", async () => {
        expect((await owner.submit("/plus/admin", "/plus/admin/users/1/disable", {})).status).toBe(403);
        expect(gateway.db.getUser(1)?.status).toBe("active");
    });

    it("rejects admin actions without the form token", async () => {
        await join("member@example.org", undefined, owner);
        const res = await owner.request("/plus/admin/users/2/disable", { method: "POST", form: {} });
        expect(res.status).toBe(403);
        expect(gateway.db.getUser(2)?.status).toBe("active");
    });
});

describe("user limit", () => {
    it("defaults to 50 users, and 0 turns the limit off", () => {
        expect(loadConfig({}).maxUsers).toBe(50);
        expect(loadConfig({ MAX_USERS: "0" }).maxUsers).toBe(0);
        expect(loadConfig({ MAX_USERS: "120" }).maxUsers).toBe(120);
        expect(loadConfig({ MAX_USERS: "lots" }).maxUsers).toBe(50);
    });

    it("counts accounts and pending invites against MAX_USERS", async () => {
        await gateway.close();
        await startGateway({ MAX_USERS: "3" });
        const owner = await setupOwner();
        await join("first@example.org", undefined, owner);
        await invite(owner, "second@example.org");
        const admin = await (await owner.get("/plus/admin")).text();
        expect(admin).toContain("3 of 3 seats used");

        const refused = await owner.submit("/plus/admin", "/plus/admin/invites", { email: "third@example.org", role: "member" });
        expect(refused.status).toBe(409);
        expect(await refused.text()).toContain("allows 3 users");

        // Re-sending an invite that already holds a seat is still allowed.
        const resent = await owner.submit("/plus/admin", "/plus/admin/invites", { email: "second@example.org", role: "member" });
        expect(resent.status).toBe(200);
    });

    it("stops an older invite from joining once the server is full", async () => {
        const owner = await setupOwner();
        const pending = await invite(owner, "late@example.org");
        await gateway.close();
        await startGateway({ MAX_USERS: "1" });
        const res = await new Client(base).submit(pending, pending, { name: "Late", password: "plum-river-lantern-42", confirm: "plum-river-lantern-42" });
        expect(res.status).toBe(409);
        expect(gateway.db.countUsers()).toBe(1);
    });
});

describe("usage insights", () => {
    it("shows per-user usage and days since sign-in to admins only", async () => {
        const owner = await setupOwner();
        const member = await join("member@example.org", undefined, owner);
        await member.get("/api/a", "application/json");
        await member.get("/api/b", "application/json");

        // A third account that has never signed in.
        const neverPath = await invite(owner, "quiet@example.org");
        await new Client(base).submit(neverPath, neverPath, { name: "Quiet", password: "plum-river-lantern-42", confirm: "plum-river-lantern-42" });
        gateway.db.db.prepare("UPDATE users SET last_login_at = NULL WHERE email = 'quiet@example.org'").run();
        // And one last seen 45 days ago.
        gateway.db.db.prepare("UPDATE users SET last_login_at = ?, last_active_at = ? WHERE email = 'member@example.org'").run(Date.now() - 45 * 86_400_000, Date.now() - 45 * 86_400_000);

        const page = await owner.get("/plus/admin/insights?sort=storage");
        expect(page.status).toBe(200);
        const html = await page.text();
        expect(html).toContain("45 days ago");
        expect(html).toContain("never signed in");
        expect(html).toContain("inactive 30+ days");
        expect(html).toContain("Storage ▾");

        const admin = await (await owner.get("/plus/admin")).text();
        expect(admin).toContain("45 days ago");

        expect((await member.get("/plus/admin/insights")).status).toBe(403);
    });

    it("counts requests per day and exports a CSV", async () => {
        const owner = await setupOwner();
        await owner.get("/api/one", "application/json");
        await owner.get("/api/two", "application/json");
        gateway.usage.flush();
        const activity = gateway.db.activitySummary().get(1)!;
        expect(activity.requests_30).toBeGreaterThanOrEqual(2);
        expect(activity.active_days_30).toBe(1);
        expect(activity.sign_ins_30).toBe(1);
        expect(gateway.db.getUser(1)!.last_active_at).toBeGreaterThan(Date.now() - 60_000);
        expect(gateway.db.dailyActiveUsers(30).at(-1)!.users).toBe(1);

        gateway.db.setUserName(1, "=HYPERLINK(1)");
        const csv = await owner.get("/plus/admin/insights.csv");
        expect(csv.headers.get("content-type")).toContain("text/csv");
        const text = await csv.text();
        expect(text.split("\r\n")[0]).toContain("days_since_sign_in");
        expect(text).toContain("'=HYPERLINK(1)");
        expect(text).toContain("owner@example.org,owner,active");
    });
});

describe("idle notes", () => {
    it("stops a user's Trilium after the idle time and starts it again on the next request", async () => {
        await setupOwner();
        const user = new Client(base);
        await user.submit("/plus/login", "/plus/login", { email: OWNER.email, password: OWNER.password });
        await user.get("/api/x", "application/json");
        expect(gateway.instances.isRunning(1)).toBe(true);

        await gateway.instances.stopIdle(Date.now() + 31 * 60_000);
        expect(gateway.instances.isRunning(1)).toBe(false);

        const echo = await (await user.get("/api/x", "application/json")).json() as Record<string, string>;
        expect(echo.path).toBe("/api/x");
    });
});
