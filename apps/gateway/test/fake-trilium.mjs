// Stands in for apps/server/dist/main.mjs in tests: the same setup API, and an echo of every other request.
import http from "node:http";

const port = Number(process.env.TRILIUM_NETWORK_PORT);
let initialized = false;

const server = http.createServer((req, res) => {
    if (req.url === "/api/setup/status") {
        res.setHeader("content-type", "application/json");
        return res.end(JSON.stringify({ isInitialized: initialized }));
    }
    if (req.method === "POST" && req.url?.startsWith("/api/setup/new-document")) {
        initialized = true;
        res.statusCode = 204;
        return res.end();
    }
    res.setHeader("content-type", "application/json");
    res.setHeader("set-cookie", "trilium.sid=from-instance; Path=/; HttpOnly");
    res.end(JSON.stringify({
        path: req.url,
        method: req.method,
        cookie: req.headers.cookie ?? null,
        forwardedFor: req.headers["x-forwarded-for"] ?? null,
        dataDir: process.env.TRILIUM_DATA_DIR,
        noAuth: process.env.TRILIUM_GENERAL_NOAUTHENTICATION,
        host: process.env.TRILIUM_NETWORK_HOST
    }));
});

server.on("upgrade", (req, socket) => {
    socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
    socket.on("data", (data) => socket.write(data));
});

server.listen(port, process.env.TRILIUM_NETWORK_HOST);
process.on("SIGTERM", () => server.close(() => process.exit(0)));
