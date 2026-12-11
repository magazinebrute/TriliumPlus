import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { chmodSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

/**
 * Encrypts values the gateway must read back, such as authenticator secrets and the email server
 * password, with AES-256-GCM. The key comes from SECRET_KEY when set (64 hex characters are used as
 * is; any other value of 32 or more characters is hashed with SHA-256), otherwise from a random key
 * kept in DATA_DIR/secret.key, readable only by the gateway's user.
 */
export class SecretBox {
    private readonly key: Buffer;

    constructor(key: Buffer) {
        if (key.length !== 32) throw new Error("The secret key must be 32 bytes");
        this.key = key;
    }

    static load(dataDir: string, envKey: string | undefined): SecretBox {
        const hex = envKey?.trim();
        if (hex) {
            if (/^[0-9a-fA-F]{64}$/.test(hex)) return new SecretBox(Buffer.from(hex, "hex"));
            if (hex.length < 32) throw new Error("SECRET_KEY must be at least 32 characters");
            return new SecretBox(createHash("sha256").update(hex, "utf8").digest());
        }
        const file = path.join(dataDir, "secret.key");
        if (!existsSync(file)) {
            writeFileSync(file, randomBytes(32).toString("hex"), { mode: 0o600, flag: "wx" });
        }
        try { chmodSync(file, 0o600); } catch { /* not the owner: leave as is */ }
        return new SecretBox(Buffer.from(readFileSync(file, "utf8").trim(), "hex"));
    }

    seal(plain: string): string {
        const iv = randomBytes(12);
        const cipher = createCipheriv("aes-256-gcm", this.key, iv);
        const body = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
        return ["v1", iv.toString("base64url"), cipher.getAuthTag().toString("base64url"), body.toString("base64url")].join(".");
    }

    open(sealed: string): string {
        const [version, iv, tag, body] = sealed.split(".");
        if (version !== "v1" || !iv || !tag || body === undefined) throw new Error("Unreadable secret");
        const decipher = createDecipheriv("aes-256-gcm", this.key, Buffer.from(iv, "base64url"));
        decipher.setAuthTag(Buffer.from(tag, "base64url"));
        return Buffer.concat([decipher.update(Buffer.from(body, "base64url")), decipher.final()]).toString("utf8");
    }
}
