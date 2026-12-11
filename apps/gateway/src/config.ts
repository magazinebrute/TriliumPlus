import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface GatewayConfig {
    /** Port the gateway listens on; Virtualmin's reverse proxy points here. */
    port: number;
    host: string;
    /** Holds gateway.db and one folder per user under users/. */
    dataDir: string;
    /** The built Trilium server entry (apps/server/dist/main.mjs) started once per user. */
    triliumMain: string;
    /** Minutes without any request or WebSocket traffic before a user's Trilium is stopped. */
    idleMinutes: number;
    /** Public address used in invite and reset links, e.g. https://notes.example.org. Optional. */
    publicUrl: string | undefined;
    /** Whether cookies carry the Secure flag. Defaults to true when publicUrl is https. */
    secureCookies: boolean;
    /** Seconds to wait for a user's Trilium to answer after starting it. */
    instanceStartTimeoutSeconds: number;
    /** Most accounts allowed, counting disabled accounts and pending invites. 0 means no limit. */
    maxUsers: number;
}

export const DEFAULT_MAX_USERS = 50;

function maxUsers(value: string | undefined): number {
    const trimmed = value?.trim();
    if (!trimmed) return DEFAULT_MAX_USERS;
    const parsed = Number.parseInt(trimmed, 10);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : DEFAULT_MAX_USERS;
}

const here = path.dirname(fileURLToPath(import.meta.url));

function defaultTriliumMain(): string {
    const candidates = [
        path.resolve(here, "../../server/dist/main.mjs"),
        "/usr/src/app/main.mjs"
    ];
    return candidates.find((candidate) => existsSync(candidate)) ?? candidates[0];
}

function int(value: string | undefined, fallback: number): number {
    const parsed = Number.parseInt(value ?? "", 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): GatewayConfig {
    const publicUrl = env.PUBLIC_URL?.trim().replace(/\/+$/, "") || undefined;
    const secureDefault = publicUrl?.startsWith("https://") ?? false;
    const secureEnv = env.COOKIE_SECURE?.trim().toLowerCase();

    return {
        port: int(env.PORT, 8080),
        host: env.HOST?.trim() || "0.0.0.0",
        dataDir: path.resolve(env.DATA_DIR?.trim() || "data"),
        triliumMain: path.resolve(env.TRILIUM_SERVER_MAIN?.trim() || defaultTriliumMain()),
        idleMinutes: int(env.IDLE_MINUTES, 30),
        publicUrl,
        secureCookies: secureEnv ? secureEnv === "true" || secureEnv === "1" : secureDefault,
        instanceStartTimeoutSeconds: int(env.INSTANCE_START_TIMEOUT, 90),
        maxUsers: maxUsers(env.MAX_USERS)
    };
}
