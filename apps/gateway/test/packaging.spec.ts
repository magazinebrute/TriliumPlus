import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const json = (file: string) => JSON.parse(readFileSync(path.join(root, file), "utf8"));
const source = (file: string) => readFileSync(path.join(root, file), "utf8");

describe("container and Virtualmin packaging", () => {
    it("installs the same runtime dependencies in the image as in development", () => {
        expect(json("container/package.json").dependencies).toEqual(json("package.json").dependencies);
        const lock = json("container/package-lock.json");
        for (const [name, version] of Object.entries(json("package.json").dependencies)) {
            expect(lock.packages[`node_modules/${name}`]?.version, name).toBe(version);
        }
    });

    it("gives the recipe only settings the gateway reads", () => {
        const recipe = json("virtualmin/triliumplus.json");
        const app = recipe.variants[0].components[0];
        const code = ["config.ts", "app.ts", "mailer.ts", "secrets.ts"].map((f) => source(`src/${f}`)).join("\n");
        for (const env of app.envs as string[]) {
            const name = env.split("=")[0];
            expect(code, name).toContain(name);
        }
        // Every placeholder is either Virtualmin's own, a declared secret or the initial-login email.
        const known = new Set(["url", "secure_cookie", "smtp_address", "smtp_port", "smtp_username", "smtp_password",
            "smtp_from", "smtp_starttls", "smtp_force_tls", recipe.initial_login.email_key, ...recipe.secrets]);
        for (const [, name] of JSON.stringify(recipe).matchAll(/\{\{(\w+)\}\}/g)) expect(known, name).toContain(name);
        expect(recipe.secrets).toContain(recipe.initial_login.password_key);
        expect(recipe.initial_login.password_min_length).toBeGreaterThanOrEqual(12);
        expect(app.ready).toEqual(["node", "/app/gateway/src/healthcheck.ts"]);
    });

    it("keeps the Virtualmin data volume where the image stores its data", () => {
        const app = json("virtualmin/triliumplus.json").variants[0].components[0];
        const containerfile = source("Containerfile");
        expect(app.volumes).toEqual([["data", "/data", "1000:1000"]]);
        expect(containerfile).toContain("DATA_DIR=/data");
        expect(containerfile).toContain("USER node");
    });
});
