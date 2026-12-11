import Database from "better-sqlite3";
import { existsSync, readdirSync, statSync } from "node:fs";
import path from "node:path";

import type { GatewayDb } from "./db.ts";

/**
 * Counts requests per user in memory and writes them to gateway.db once a minute, so proxying a
 * request never waits on a database write.
 */
export class UsageTracker {
    private pending = new Map<number, { requests: number; lastAt: number }>();
    private timer: NodeJS.Timeout | undefined;
    private readonly db: GatewayDb;

    constructor(db: GatewayDb) {
        this.db = db;
    }

    start(intervalMs = 60_000) {
        this.timer = setInterval(() => this.flush(), intervalMs);
        this.timer.unref();
    }

    hit(userId: number, at = Date.now()) {
        const entry = this.pending.get(userId);
        if (entry) {
            entry.requests++;
            entry.lastAt = at;
        } else {
            this.pending.set(userId, { requests: 1, lastAt: at });
        }
    }

    /** Live-update traffic: moves last-active forward without counting a request. */
    touch(userId: number, at = Date.now()) {
        const entry = this.pending.get(userId);
        if (entry) entry.lastAt = at;
        else this.pending.set(userId, { requests: 0, lastAt: at });
    }

    flush() {
        if (!this.pending.size) return;
        const hits = this.pending;
        this.pending = new Map();
        try {
            this.db.recordActivity(hits);
        } catch (error) {
            console.error("[usage] could not save activity:", error);
        }
    }

    stop() {
        if (this.timer) clearInterval(this.timer);
        this.flush();
    }
}

export interface NoteStats {
    /** The user's own notes, not counting Trilium's built-in hidden notes or deleted ones. */
    notes: number | null;
    /** Most recent change to one of their notes, as an epoch time. */
    lastEditAt: number | null;
    /** Everything in their folder: database, attachments, backups and logs. */
    bytes: number;
}

function folderBytes(dir: string): number {
    let total = 0;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        try {
            if (entry.isDirectory()) total += folderBytes(full);
            else if (entry.isFile()) total += statSync(full).size;
        } catch { /* removed while counting */ }
    }
    return total;
}

/** Reads each user's notes database read-only for counts; results are kept for five minutes. */
export class NoteStatsReader {
    private readonly cache = new Map<number, { at: number; stats: NoteStats }>();
    private readonly userDir: (userId: number) => string;

    constructor(userDir: (userId: number) => string) {
        this.userDir = userDir;
    }

    get(userId: number, now = Date.now()): NoteStats {
        const cached = this.cache.get(userId);
        if (cached && now - cached.at < 5 * 60_000) return cached.stats;
        const stats = this.read(userId);
        this.cache.set(userId, { at: now, stats });
        return stats;
    }

    private read(userId: number): NoteStats {
        const dir = this.userDir(userId);
        if (!existsSync(dir)) return { notes: null, lastEditAt: null, bytes: 0 };
        const stats: NoteStats = { notes: null, lastEditAt: null, bytes: folderBytes(dir) };
        const dbPath = path.join(dir, "document.db");
        if (!existsSync(dbPath)) return stats;
        let db: Database.Database | undefined;
        try {
            db = new Database(dbPath, { readonly: true, fileMustExist: true });
            db.pragma("busy_timeout = 2000");
            const row = db.prepare(`SELECT COUNT(*) AS n, MAX(utcDateModified) AS last FROM notes
                WHERE isDeleted = 0 AND noteId <> 'root' AND noteId NOT LIKE '\\_%' ESCAPE '\\'`).get() as { n: number; last: string | null };
            stats.notes = row.n;
            stats.lastEditAt = row.last ? Date.parse(row.last.replace(" ", "T")) || null : null;
        } catch (error) {
            console.error(`[usage] could not read notes for user ${userId}:`, error);
        } finally {
            db?.close();
        }
        return stats;
    }
}
