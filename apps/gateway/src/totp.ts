import { randomInt } from "node:crypto";
import qrcode from "qrcode-generator";
import { generateConfig, Hotp, Totp } from "time2fa";

/** 160-bit secrets, as RFC 4226 recommends and Trilium's own TOTP uses. */
const SECRET_SIZE = 20;
const PERIOD_SECONDS = 30;
/** Steps accepted either side of now, so a phone clock 30 seconds off still works. */
const DRIFT = 1;

export function newTotpSecret(issuer: string, account: string): { secret: string; url: string } {
    const key = Totp.generateKey({ issuer, user: account }, { secretSize: SECRET_SIZE });
    return { secret: key.secret, url: key.url };
}

function config(secret: string) {
    return generateConfig({ secretSize: Math.floor(secret.trim().replaceAll("=", "").length * 5 / 8) });
}

/**
 * Returns the time step the code belongs to, or null. Steps at or before `lastUsedStep` are refused, so
 * a code someone watched being typed can't be used a second time.
 */
export function matchTotp(secret: string, code: string, lastUsedStep: number | null, now = Date.now()): number | null {
    const passcode = code.replace(/\s+/g, "");
    if (!/^\d{6}$/.test(passcode)) return null;
    const current = Math.floor(now / 1000 / PERIOD_SECONDS);
    const first = Math.max(current - DRIFT, (lastUsedStep ?? -Infinity) + 1);
    try {
        for (let step = first; step <= current + DRIFT; step++) {
            if (Hotp.validate({ passcode, secret: secret.trim(), counter: step }, config(secret))) return step;
        }
    } catch {
        return null;
    }
    return null;
}

/** The code an authenticator shows right now; used by tests. */
export function totpCode(secret: string, now = Date.now()): string {
    return Hotp.generatePasscode({ secret: secret.trim(), counter: Math.floor(now / 1000 / PERIOD_SECONDS) }, config(secret));
}

/** The otpauth:// address as an SVG QR code, drawn on the server so the page loads no scripts. */
export function qrSvg(text: string): string {
    const qr = qrcode(0, "M");
    qr.addData(text);
    qr.make();
    return qr.createSvgTag({ cellSize: 5, margin: 4, scalable: true })
        .replace("<svg ", `<svg role="img" aria-label="QR code for your authenticator app" style="width:200px;height:200px;background:#fff" `);
}

export function sixDigitCode(): string {
    return String(randomInt(0, 1_000_000)).padStart(6, "0");
}

/** Ten recovery codes like `k7rq-2mxw-9pfd`, avoiding look-alike characters. */
export function newRecoveryCodes(count = 10): string[] {
    const alphabet = "23456789abcdefghjkmnpqrstuvwxyz";
    return Array.from({ length: count }, () =>
        Array.from({ length: 3 }, () => Array.from({ length: 4 }, () => alphabet[randomInt(alphabet.length)]).join("")).join("-"));
}

export function normalizeRecoveryCode(code: string): string {
    return code.trim().toLowerCase().replace(/[^a-z0-9]/g, "").replace(/(.{4})(?=.)/g, "$1-");
}
