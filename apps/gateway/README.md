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

- **Two-step sign-in:** after the password, people confirm with an authenticator app (TOTP, reusing
  the `time2fa` library Trilium uses), an emailed 6-digit code (10 minutes, 5 tries, one a minute, five an
  hour), or one of 10 single-use recovery codes. They can ask a browser not to ask again for 30 days.
  Five wrong codes end the attempt. The owner chooses the policy: required for everyone (default),
  administrators only, or optional; people without a method are sent to set one up before their notes
  open. Administrators can reset a member's second factor.
- **Email server:** set by `SMTP_*` variables, or by the owner in Admin, Settings, with a test-email
  button. Fields set by variables show read-only. With email set up, invites and reset links are
  emailed, and people get notices for a new browser, password and 2FA changes, and recovery-code use.
- **Secrets at rest:** authenticator secrets and the saved SMTP password are encrypted with AES-256-GCM
  under `SECRET_KEY`, or a key generated into `DATA_DIR/secret.key`. Passwords, recovery codes, email
  codes and session tokens are stored only as hashes.
- **Usage insights** (`/plus/admin/insights`, admins only): per user, last sign-in and days since, last
  time they used their notes, days active and sign-ins in the last 30 days, failed sign-ins, note count,
  last edit and storage; totals, people flagged inactive 30+ days or never signed in, a daily chart, and a
  CSV download. Activity is counted in memory and saved once a minute.

Gateway pages live under `/plus/`: `setup`, `login`, `2fa`, `2fa/setup`, `account`, `admin`,
`admin/insights`, `admin/settings`, `admin/log`, and the one-time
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
| `MFA_POLICY` | set in Admin, Settings (`all`) | `all`, `admins` or `optional`; when set, the settings page can't change it |
| `SMTP_HOST` | | Email server name |
| `SMTP_PORT` | `587`, or `465` with `tls` | Email server port |
| `SMTP_SECURITY` | `starttls` | `starttls`, `tls` or `none` |
| `SMTP_USER` / `SMTP_PASSWORD` | | Email server login, if it needs one |
| `SMTP_FROM` | | From address, e.g. `TriliumPlus <notes@example.org>` |
| `SMTP_STARTTLS` / `SMTP_FORCE_TLS` | | Virtualmin's form of `SMTP_SECURITY`: `false`/`false` none, `true`/`false` STARTTLS, `true`/`true` TLS. Ignored without `SMTP_HOST` |
| `SECRET_KEY` | generated into `DATA_DIR/secret.key` | Encrypts stored secrets: 64 hex characters, or any value of 32 characters or more. Don't change it after setup |
| `INITIAL_ADMIN_EMAIL` / `INITIAL_ADMIN_PASSWORD` | | On an empty install, create the administrator with these instead of waiting for the first visitor |
| `INITIAL_ADMIN_NAME` | `Administrator` | Display name for that administrator |
| `IDLE_MINUTES` | `30` | Stop a user's Trilium after this long without traffic |
| `INSTANCE_START_TIMEOUT` | `90` | Seconds to wait for a user's Trilium to start |
| `TRILIUM_SERVER_MAIN` | `../server/dist/main.mjs` | The Trilium server entry started per user |

## Container image

`Containerfile` builds the Trilium server and the gateway into one image that runs as the `node` user (1000)
and keeps everything in `/data`. Build it from the repository root:

```bash
podman build -t docker.io/texasman35/triliumplus:latest -f apps/gateway/Containerfile .
podman run -d -p 8080:8080 -v triliumplus:/data \
  -e PUBLIC_URL=https://notes.example.org \
  -e INITIAL_ADMIN_EMAIL=it@example.org -e INITIAL_ADMIN_PASSWORD='a long passphrase' \
  docker.io/texasman35/triliumplus:latest
```

`container/package.json` and its lockfile pin the gateway's runtime dependencies for the image; a test
fails if they drift from `package.json`.

The `triliumplus` GitHub workflow runs the tests on every change here. Pushing a tag such as `plus-v0.1.0`
builds the image and publishes it to `ghcr.io/<owner>/<repo>`, and to `docker.io/texasman35/triliumplus`
when the repository has `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` secrets. Tags start with `plus-` so they
don't start upstream Trilium's own `v*` release workflow.

## Installing on Virtualmin (rootless Podman)

`virtualmin/triliumplus.json` is the application recipe, built the same way as Koha OfflinePlus:

1. Publish the image to Docker Hub as above (Virtualmin pulls from Docker Hub, not ghcr.io).
2. Create a virtual server for the site, e.g. `notes.example.org`, with SSL.
3. In Virtualmin's Podman applications, add `virtualmin/triliumplus.json` as a recipe and install it on that
   server. The form asks for the administrator's email and password (12 characters or more) and,
   optionally, an outgoing mail server for sign-in codes and invites.
4. Sign in at the site with that email and password and set up two-step sign-in.

The recipe passes the site address, a generated `SECRET_KEY` and the mail settings to the container, and keeps
data in the server's `containers/<name>/data` folder (owned by 1000:1000). It needs about 1 GB of free memory:
each signed-in user's Trilium uses about 130 MB and stops after `IDLE_MINUTES`. To change `MAX_USERS` (50), edit
it in the recipe before installing. Mail settings left blank can be entered later in Admin, Settings.
