import type { IncomingMessage, ServerResponse } from "node:http";
import http from "node:http";
import net from "node:net";
import type { Duplex } from "node:stream";

/** Cookies the gateway owns; they never reach a user's Trilium. */
export const GATEWAY_COOKIE_PREFIX = "tplus_";

const HOP_BY_HOP = new Set([
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"
]);

export function stripGatewayCookies(cookieHeader: string | undefined): string | undefined {
    if (!cookieHeader) return undefined;
    const kept = cookieHeader.split(";").map((part) => part.trim()).filter((part) => part && !part.startsWith(GATEWAY_COOKIE_PREFIX));
    return kept.length ? kept.join("; ") : undefined;
}

export function clientIp(req: IncomingMessage): string {
    return req.socket.remoteAddress ?? "";
}

function forwardedHeaders(req: IncomingMessage, keepUpgrade: boolean): http.OutgoingHttpHeaders {
    const headers: http.OutgoingHttpHeaders = {};
    for (const [name, value] of Object.entries(req.headers)) {
        if (value === undefined) continue;
        if (!keepUpgrade && HOP_BY_HOP.has(name)) continue;
        if (name === "cookie") continue;
        headers[name] = value;
    }
    const cookie = stripGatewayCookies(req.headers.cookie);
    if (cookie) headers.cookie = cookie;

    // The gateway is the only client of the instance: forward who really asked, as one trusted hop.
    const priorFor = req.headers["x-forwarded-for"];
    const ip = clientIp(req);
    headers["x-forwarded-for"] = priorFor ? `${priorFor}, ${ip}` : ip;
    headers["x-forwarded-proto"] = req.headers["x-forwarded-proto"] ?? ((req.socket as { encrypted?: boolean }).encrypted ? "https" : "http");
    headers["x-forwarded-host"] = req.headers["x-forwarded-host"] ?? req.headers.host ?? "";
    return headers;
}

export function proxyHttp(req: IncomingMessage, res: ServerResponse, port: number, onActivity: () => void) {
    const upstream = http.request({
        host: "127.0.0.1",
        port,
        method: req.method,
        path: req.url,
        headers: forwardedHeaders(req, false)
    }, (upstreamRes) => {
        const headers: http.OutgoingHttpHeaders = {};
        for (const [name, value] of Object.entries(upstreamRes.headers)) {
            if (value !== undefined && !HOP_BY_HOP.has(name)) headers[name] = value;
        }
        res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.statusMessage, headers);
        upstreamRes.on("data", onActivity);
        upstreamRes.pipe(res);
    });
    upstream.on("error", (error) => {
        if (!res.headersSent) {
            res.writeHead(502, { "content-type": "text/plain; charset=utf-8" });
            res.end("Your notes are starting or restarting. Reload the page in a few seconds.");
        } else {
            res.destroy(error);
        }
    });
    req.on("data", onActivity);
    req.pipe(upstream);
}

/** Forwards a WebSocket upgrade (Trilium's live updates) once the caller has checked the session. */
export function proxyUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer, port: number, onActivity: () => void, onClose: () => void) {
    const upstream = net.connect(port, "127.0.0.1", () => {
        const headers = forwardedHeaders(req, true);
        const lines = [`${req.method} ${req.url} HTTP/${req.httpVersion}`];
        for (const [name, value] of Object.entries(headers)) {
            for (const item of Array.isArray(value) ? value : [value]) lines.push(`${name}: ${item}`);
        }
        upstream.write(`${lines.join("\r\n")}\r\n\r\n`);
        if (head.length) upstream.write(head);
        socket.pipe(upstream);
        upstream.pipe(socket);
    });
    let closed = false;
    const close = () => {
        if (closed) return;
        closed = true;
        socket.destroy();
        upstream.destroy();
        onClose();
    };
    upstream.on("data", onActivity);
    socket.on("data", onActivity);
    upstream.on("error", close);
    socket.on("error", close);
    upstream.on("close", close);
    socket.on("close", close);
}
