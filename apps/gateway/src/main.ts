import { existsSync } from "node:fs";

import { createGateway } from "./app.ts";
import { loadConfig } from "./config.ts";

const config = loadConfig();
if (!existsSync(config.triliumMain)) {
    console.error(`[gateway] Trilium server not found at ${config.triliumMain}. Build it with "pnpm server:build" or set TRILIUM_SERVER_MAIN.`);
    process.exit(1);
}

const gateway = createGateway(config);
await gateway.initialAdmin;
gateway.server.listen(config.port, config.host, () => {
    console.log(`[gateway] TriliumPlus listening on http://${config.host}:${config.port}, data in ${config.dataDir}`);
});

let shuttingDown = false;
for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.on(signal, () => {
        if (shuttingDown) return;
        shuttingDown = true;
        console.log(`[gateway] ${signal}: stopping every user's notes`);
        gateway.close().then(() => process.exit(0), () => process.exit(1));
    });
}
