import { type ChildProcess, spawn } from "node:child_process";
import { createWriteStream, mkdirSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";

export interface InstanceOptions {
    dataDir: string;
    triliumMain: string;
    idleMinutes: number;
    startTimeoutSeconds: number;
    log?: (message: string) => void;
}

interface Instance {
    userId: number;
    port: number;
    child: ChildProcess;
    ready: Promise<number>;
    lastActivity: number;
    openSockets: number;
    stopping: boolean;
}

export interface InstanceStatus {
    userId: number;
    port: number;
    lastActivity: number;
    openSockets: number;
}

function freePort(): Promise<number> {
    return new Promise((resolve, reject) => {
        const server = net.createServer();
        server.unref();
        server.on("error", reject);
        server.listen(0, "127.0.0.1", () => {
            const address = server.address();
            server.close(() => (typeof address === "object" && address ? resolve(address.port) : reject(new Error("no port"))));
        });
    });
}

function requestJson(port: number, method: string, urlPath: string): Promise<{ status: number; body: unknown }> {
    return new Promise((resolve, reject) => {
        const req = http.request({ host: "127.0.0.1", port, method, path: urlPath, headers: { "content-type": "application/json", accept: "application/json" }, timeout: 120_000 }, (res) => {
            const chunks: Buffer[] = [];
            res.on("data", (chunk: Buffer) => chunks.push(chunk));
            res.on("end", () => {
                const text = Buffer.concat(chunks).toString("utf8");
                let body: unknown = text;
                try { body = text ? JSON.parse(text) : undefined; } catch { /* not JSON */ }
                resolve({ status: res.statusCode ?? 0, body });
            });
        });
        req.on("error", reject);
        req.on("timeout", () => req.destroy(new Error("timeout")));
        req.end(method === "POST" ? "{}" : undefined);
    });
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Starts one Trilium server per user, on a free loopback port, with Trilium's own login turned off.
 * Only the gateway can reach these ports, and it forwards a request only after checking the user's session.
 */
export class InstanceManager {
    private readonly instances = new Map<number, Instance>();
    private sweeper: NodeJS.Timeout | undefined;
    private readonly log: (message: string) => void;
    private readonly options: InstanceOptions;

    constructor(options: InstanceOptions) {
        this.options = options;
        this.log = options.log ?? ((message) => console.log(`[instances] ${message}`));
    }

    userDataDir(userId: number): string {
        return path.join(this.options.dataDir, "users", String(userId));
    }

    startSweeper(intervalMs = 60_000) {
        this.sweeper = setInterval(() => void this.stopIdle(), intervalMs);
        this.sweeper.unref();
    }

    status(): InstanceStatus[] {
        return [...this.instances.values()].map(({ userId, port, lastActivity, openSockets }) => ({ userId, port, lastActivity, openSockets }));
    }

    isRunning(userId: number): boolean {
        return this.instances.has(userId);
    }

    touch(userId: number) {
        const instance = this.instances.get(userId);
        if (instance) instance.lastActivity = Date.now();
    }

    socketOpened(userId: number) {
        const instance = this.instances.get(userId);
        if (instance) instance.openSockets++;
    }

    socketClosed(userId: number) {
        const instance = this.instances.get(userId);
        if (instance) instance.openSockets = Math.max(0, instance.openSockets - 1);
    }

    /** Resolves to the port of the user's running Trilium, starting it first if needed. */
    ensure(userId: number): Promise<number> {
        const existing = this.instances.get(userId);
        if (existing && !existing.stopping) {
            existing.lastActivity = Date.now();
            return existing.ready;
        }
        return this.start(userId);
    }

    private async start(userId: number): Promise<number> {
        const port = await freePort();
        const dataDir = this.userDataDir(userId);
        mkdirSync(dataDir, { recursive: true });
        const logStream = createWriteStream(path.join(dataDir, "instance-console.log"), { flags: "a" });

        const child = spawn(process.execPath, [this.options.triliumMain], {
            cwd: path.dirname(this.options.triliumMain),
            env: {
                PATH: process.env.PATH,
                HOME: dataDir,
                NODE_ENV: "production",
                TZ: process.env.TZ,
                LANG: process.env.LANG,
                TRILIUM_DATA_DIR: dataDir,
                TRILIUM_NETWORK_HOST: "127.0.0.1",
                TRILIUM_NETWORK_PORT: String(port),
                TRILIUM_NETWORK_TRUSTEDREVERSEPROXY: "loopback",
                TRILIUM_GENERAL_NOAUTHENTICATION: "true",
                TRILIUM_SECURITY_BACKEND_SCRIPTING_ENABLED: "false",
                TRILIUM_SECURITY_SQL_CONSOLE_ENABLED: "false"
            },
            stdio: ["ignore", "pipe", "pipe"]
        });
        child.stdout?.pipe(logStream);
        child.stderr?.pipe(logStream);

        const instance: Instance = {
            userId, port, child,
            ready: Promise.resolve(port),
            lastActivity: Date.now(),
            openSockets: 0,
            stopping: false
        };
        this.instances.set(userId, instance);
        this.log(`starting Trilium for user ${userId} on port ${port}`);

        const exited = new Promise<never>((_, reject) => {
            child.once("exit", (code, signal) => {
                if (this.instances.get(userId) === instance) this.instances.delete(userId);
                logStream.end();
                this.log(`Trilium for user ${userId} exited (${signal ?? code})`);
                reject(new Error(`Trilium for user ${userId} exited during start (${signal ?? code})`));
            });
        });
        exited.catch(() => undefined);

        instance.ready = Promise.race([this.waitUntilReady(port), exited]).then(() => port, async (error: unknown) => {
            await this.stop(userId);
            throw error;
        });
        return instance.ready;
    }

    private async waitUntilReady(port: number): Promise<void> {
        const deadline = Date.now() + this.options.startTimeoutSeconds * 1000;
        let status: { isInitialized?: boolean } | undefined;
        while (Date.now() < deadline) {
            try {
                const res = await requestJson(port, "GET", "/api/setup/status");
                if (res.status === 200) {
                    status = res.body as { isInitialized?: boolean };
                    break;
                }
            } catch { /* not listening yet */ }
            await sleep(250);
        }
        if (!status) throw new Error(`Trilium did not answer on port ${port} within ${this.options.startTimeoutSeconds}s`);
        if (status.isInitialized) return;

        // A new user: create an empty knowledge base, without Trilium's demo notes.
        const created = await requestJson(port, "POST", "/api/setup/new-document?skipDemoDb");
        if (created.status >= 400) throw new Error(`Creating the database failed with HTTP ${created.status}`);
        while (Date.now() < deadline) {
            const res = await requestJson(port, "GET", "/api/setup/status");
            if ((res.body as { isInitialized?: boolean })?.isInitialized) return;
            await sleep(250);
        }
        throw new Error("Trilium did not finish creating the database in time");
    }

    async stop(userId: number): Promise<void> {
        const instance = this.instances.get(userId);
        if (!instance) return;
        instance.stopping = true;
        const { child } = instance;
        if (child.exitCode !== null || child.signalCode !== null) {
            this.instances.delete(userId);
            return;
        }
        await new Promise<void>((resolve) => {
            const timer = setTimeout(() => child.kill("SIGKILL"), 10_000);
            child.once("exit", () => {
                clearTimeout(timer);
                resolve();
            });
            child.kill("SIGTERM");
        });
        this.instances.delete(userId);
    }

    async stopIdle(now = Date.now()) {
        const limit = this.options.idleMinutes * 60_000;
        const idle = [...this.instances.values()].filter((instance) => !instance.stopping && now - instance.lastActivity >= limit);
        for (const instance of idle) {
            this.log(`stopping idle Trilium for user ${instance.userId}`);
            await this.stop(instance.userId);
        }
    }

    async stopAll() {
        if (this.sweeper) clearInterval(this.sweeper);
        await Promise.all([...this.instances.keys()].map((userId) => this.stop(userId)));
    }
}
