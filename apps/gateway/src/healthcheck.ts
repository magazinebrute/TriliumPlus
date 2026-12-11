// Container health probe: exits 0 when the gateway answers on its own port.
// Used by the image's HEALTHCHECK and by the Virtualmin recipe's "ready" command.
const port = process.env.PORT || "8080";
try {
    const res = await fetch(`http://127.0.0.1:${port}/plus/healthz`, { signal: AbortSignal.timeout(3000) });
    process.exit(res.ok ? 0 : 1);
} catch {
    process.exit(1);
}
