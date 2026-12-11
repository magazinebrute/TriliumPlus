import { defineConfig } from "vitest/config";

export default defineConfig({
    test: {
        name: "@triliumplus/gateway",
        environment: "node",
        include: ["test/**/*.spec.ts"],
        testTimeout: 30_000,
        hookTimeout: 30_000
    }
});
