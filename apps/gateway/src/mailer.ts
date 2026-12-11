import nodemailer from "nodemailer";

import type { GatewayDb } from "./db.ts";
import type { SecretBox } from "./secrets.ts";

export type SmtpSecurity = "starttls" | "tls" | "none";

export interface SmtpSettings {
    host: string;
    port: number;
    security: SmtpSecurity;
    user: string;
    password: string;
    from: string;
}

export interface MailMessage {
    to: string;
    subject: string;
    text: string;
}

export type SendMail = (settings: SmtpSettings, message: MailMessage) => Promise<void>;

/** Names of the environment variables; when any is set the wizard shows that field read-only. */
export const SMTP_ENV = {
    host: "SMTP_HOST",
    port: "SMTP_PORT",
    security: "SMTP_SECURITY",
    user: "SMTP_USER",
    password: "SMTP_PASSWORD",
    from: "SMTP_FROM"
} as const;

export type SmtpField = keyof typeof SMTP_ENV;

/**
 * Virtualmin passes the chosen encryption as two switches, SMTP_STARTTLS and SMTP_FORCE_TLS: plain is
 * false/false, STARTTLS true/false and SSL true/true. Returns "" when neither is set, or when SMTP_HOST is
 * empty: an install whose mail fields were left blank still sends false/false, and that must not lock the
 * wizard's encryption choice.
 */
export function securityFromSwitches(env: NodeJS.ProcessEnv): SmtpSecurity | "" {
    const on = (name: string) => env[name]?.trim().toLowerCase();
    const starttls = on("SMTP_STARTTLS"), force = on("SMTP_FORCE_TLS");
    if (!env.SMTP_HOST?.trim() || (!starttls && !force)) return "";
    if (force === "true") return "tls";
    return starttls === "true" ? "starttls" : "none";
}

export function defaultPort(security: SmtpSecurity): number {
    return security === "tls" ? 465 : 587;
}

export const sendWithNodemailer: SendMail = async (settings, message) => {
    const transport = nodemailer.createTransport({
        host: settings.host,
        port: settings.port,
        secure: settings.security === "tls",
        requireTLS: settings.security === "starttls",
        ignoreTLS: settings.security === "none",
        auth: settings.user ? { user: settings.user, pass: settings.password } : undefined,
        connectionTimeout: 15_000,
        greetingTimeout: 15_000,
        socketTimeout: 30_000
    });
    try {
        await transport.sendMail({ from: settings.from, to: message.to, subject: message.subject, text: message.text });
    } finally {
        transport.close();
    }
};

/** Email server settings: each field from its environment variable when set, otherwise from the admin wizard. */
export class Mailer {
    private readonly db: GatewayDb;
    private readonly box: SecretBox;
    private readonly env: NodeJS.ProcessEnv;
    private readonly send: SendMail;

    constructor(db: GatewayDb, box: SecretBox, env: NodeJS.ProcessEnv, send: SendMail) {
        this.db = db;
        this.box = box;
        this.env = env;
        this.send = send;
    }

    fromEnv(field: SmtpField): boolean {
        if (field === "security" && securityFromSwitches(this.env)) return true;
        return !!this.env[SMTP_ENV[field]]?.trim();
    }

    private stored(field: SmtpField): string {
        const value = this.db.getSetting(`smtp.${field}`) ?? "";
        if (field === "password" && value) {
            try { return this.box.open(value); } catch { return ""; }
        }
        return value;
    }

    settings(): SmtpSettings {
        const read = (field: SmtpField) => this.env[SMTP_ENV[field]]?.trim() || this.stored(field);
        const securityRaw = read("security").toLowerCase() || securityFromSwitches(this.env);
        const security: SmtpSecurity = securityRaw === "tls" || securityRaw === "none" ? securityRaw : "starttls";
        const port = Number.parseInt(read("port"), 10);
        return {
            host: read("host"),
            port: Number.isFinite(port) && port > 0 ? port : defaultPort(security),
            security,
            user: read("user"),
            password: read("password"),
            from: read("from")
        };
    }

    configured(): boolean {
        const s = this.settings();
        return !!s.host && !!s.from;
    }

    /** Saves wizard values for the fields not set by environment variables. An empty password keeps the saved one. */
    save(values: Partial<Record<SmtpField, string>>) {
        for (const field of Object.keys(SMTP_ENV) as SmtpField[]) {
            if (this.fromEnv(field) || values[field] === undefined) continue;
            const value = values[field]!.trim();
            if (field === "password") {
                if (value) this.db.setSetting("smtp.password", this.box.seal(value));
                continue;
            }
            this.db.setSetting(`smtp.${field}`, value);
        }
    }

    clearPassword() {
        if (!this.fromEnv("password")) this.db.setSetting("smtp.password", "");
    }

    async sendMail(message: MailMessage): Promise<void> {
        if (!this.configured()) throw new Error("No email server is set up");
        await this.send(this.settings(), message);
    }
}
