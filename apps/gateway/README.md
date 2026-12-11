# TriliumPlus gateway

The gateway is TriliumPlus's front door. It signs people in, manages the organization's users, and gives
each user a private Trilium of their own. Trilium itself runs unchanged behind it.

```
browser ──> gateway (:8080) ──> Trilium for user 1 (127.0.0.1, random port, data/users/1)
                            ──> Trilium for user 2 (127.0.0.1, random port, data/users/2)
```

- **First run:** the first person to open the site creates the administrator account (stored as the `owner`
  role). After that, accounts exist only by invite.
- **Roles:** the owner manages everything and is the only one who can make other administrators;
  administrators invite, disable, reset and delete members; members use their own notes.
- **Signed-out requests** of any kind, pages, API calls and share links alike, are redirected to
  `/plus/login` and never reach a Trilium instance.
- **Closed Trilium routes:** Trilium's own password and token logins, ETAPI, the web clipper, OpenID
  sign-in and the setup wizard's sync and restore are answered by the gateway with 404, even for signed-in
  users (`BLOCKED_PREFIXES` in `src/app.ts`).
- **Instances** start at sign-in, run with Trilium's own login turned off on 127.0.0.1 only, and stop
  after `IDLE_MINUTES` without traffic. A new user's database is created empty on first start.
- **Deleting a user** moves their folder to `data/deleted/` instead of erasing it.

- **Usage insights** (`/plus/admin/insights`, admins only): per user, last sign-in and days since, last
  time they used their notes, days active and sign-ins in the last 30 days, failed sign-ins, note count,
  last edit and storage; totals, people flagged inactive 30+ days or never signed in, a daily chart, and a
  CSV download. Activity is counted in memory and saved once a minute.

Gateway pages live under `/plus/`: `setup`, `login`, `account`, `admin`, `admin/insights`, `admin/log`, and the one-time
`invite/<token>` and `reset/<token>` links. Inside Trilium, the main menu has **Account and security** and
**Organization admin** next to **Log out**.

## Running it

```bash
pnpm install
pnpm server:build          # builds the Trilium server the gateway starts per user
pnpm gateway:start         # http://localhost:8080
pnpm gateway:test
```

The gateway runs its TypeScript directly on Node 22.18 or later (type stripping), so it has no build step.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `8080` | Port the gateway listens on |
| `HOST` | `0.0.0.0` | Address the gateway listens on |
| `DATA_DIR` | `./data` | Holds `gateway.db` and `users/<id>/` |
| `PUBLIC_URL` | from the request | Address used in invite and reset links, e.g. `https://notes.example.org` |
| `COOKIE_SECURE` | `true` when `PUBLIC_URL` is https | Mark cookies Secure |
| `TRUST_PROXY` | `loopback, uniquelocal` | Proxies whose `X-Forwarded-For` is trusted (Express syntax) |
| `MAX_USERS` | `50` | Most accounts allowed, counting disabled accounts and pending invites; `0` for no limit |
| `IDLE_MINUTES` | `30` | Stop a user's Trilium after this long without traffic |
| `INSTANCE_START_TIMEOUT` | `90` | Seconds to wait for a user's Trilium to start |
| `TRILIUM_SERVER_MAIN` | `../server/dist/main.mjs` | The Trilium server entry started per user |
