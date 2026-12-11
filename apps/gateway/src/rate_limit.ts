const WINDOW_MS = 15 * 60 * 1000;
export const MAX_PER_ACCOUNT = 10;
export const MAX_PER_IP = 30;

/** Counts failed sign-ins per account and per IP address over a sliding 15-minute window. */
export class RateLimiter {
    private readonly failures = new Map<string, number[]>();

    private recent(key: string, now: number): number[] {
        const kept = (this.failures.get(key) ?? []).filter((at) => now - at < WINDOW_MS);
        if (kept.length) this.failures.set(key, kept);
        else this.failures.delete(key);
        return kept;
    }

    /** Returns which limit is hit, or undefined when the attempt may go ahead. */
    blocked(ip: string, email: string, now = Date.now()): "account" | "ip" | undefined {
        if (this.recent(`a:${email.toLowerCase()}`, now).length >= MAX_PER_ACCOUNT) return "account";
        if (this.recent(`i:${ip}`, now).length >= MAX_PER_IP) return "ip";
        return undefined;
    }

    fail(ip: string, email: string, now = Date.now()) {
        for (const key of [`a:${email.toLowerCase()}`, `i:${ip}`]) {
            this.failures.set(key, [...this.recent(key, now), now]);
        }
    }

    succeed(email: string) {
        this.failures.delete(`a:${email.toLowerCase()}`);
    }
}
