### TheOneFile_Verse

<p align="center">
  <img src="https://img.shields.io/badge/License-Unlicense-576169?style=for-the-badge&labelColor=01284b" alt="License: Unlicense">
  <img src="https://img.shields.io/badge/TheOneFile-4.2.2-blue" alt="TheOneFile 4.2.2">
  <a href="https://github.com/gelatinescreams/The-One-File/tree/main/theonefile_verse">
  <img src="https://img.shields.io/badge/TheOneFile_Verse-2.1.2-blue" alt="Docker Version 2.1.2">
  </a>
</p>

*As it turns out, there can be more than one (and now in 2D,3D and 4D "VR")*

![Three people editing the same homelab map live in TheOneFile_Verse](https://raw.githubusercontent.com/gelatinescreams/The-One-File/refs/heads/main/assets/clips/verse-multiplayer.gif)

An easily deployable, Docker based, real time collaboration server with mutli network device discovery, auto service & selfh.st/icons tagging, user accounts, email authentication, SSO, role based access control and more. All configurable via a robust admin panel.

When you're done collaborating, each person can save their own portable copy. That file works exactly like the original TheOneFile: fully offline, self contained, editable anywhere. Import it back into the TheOneFile_Verse anytime to continue collaborating.

**AND/OR**

Rooms auto save your work, no manual exports required. Admins can run as many rooms as needed, a multiOneFileverse of parallel diagrams. Host it privately or open it to the internet (use tons of caution and a secure reverse proxy).

* [TheOneFile_Verse online demo](https://multiverse.therecanonlybe.one/s/0388e827-e374-435a-bea1-8702db394e73)
* *join from different browsers to see real time changes*
* [TheOneFile_Verse landing page](https://multiverse.therecanonlybe.one)
* [TheOneFile_Verse admin demo](https://therecanonlybe.one/theonefile_verse/demo-admin.html)

### Option 1: Easiest

```bash
docker run -d -p 10101:10101 -v theonefile-data:/app/data ghcr.io/gelatinescreams/theonefile_verse:latest
```

Or with docker compose, create a `docker-compose.yml`:

```yaml
services:
  theonefile_verse:
    image: ghcr.io/gelatinescreams/theonefile_verse:latest
    ports:
      - "10101:10101"
    volumes:
      - ./data:/app/data
    restart: unless-stopped
```

Then run:
```bash
docker compose up -d
```

Open `http://localhost:10101`

### First run: the setup token **NEW 2.1.2**

Until an admin exists, the server prints a one time setup token to its log at every start:

```bash
docker compose logs theonefile_verse | grep "SETUP TOKEN"
```

The setup page asks for it, so nobody who merely reaches the port first can claim the admin account.
Or skip the page: set `ADMIN_EMAIL` and `ADMIN_PASSWORD` and the admin is created at boot.

### The example compose file **Changed 2.1.2**

The `docker-compose.yml` in this folder is hardened for production:

* The app port is published on `127.0.0.1:10101` only. Put a reverse proxy (Caddy, nginx, Traefik) in
  front of it on the same host. If you really want the port open to your network without a proxy,
  change it to `"10101:10101"`.
* Redis needs a password. Set `REDIS_PASSWORD` in `.env` (`openssl rand -hex 24`); compose refuses to
  start without it, writes the password to a private file in Redis's temporary folder at start (so it never
  shows in the process list), and hands the app `REDIS_URL=redis://:<password>@redis:6379`. Redis sits on an
  internal network with no route out.
* `NET_RAW` is no longer granted. Raw ICMP ping from inside the container needs it; the TCP and HTTP
  checks do not. To get ICMP ping back, add `- NET_RAW` under `cap_add` of the `theonefile_verse`
  service.
* Behind a reverse proxy with https, set `PUBLIC_URL` (for example `https://verse.example.com`) and
  `TRUSTED_PROXY_COUNT=1` in `.env`. Without them sign in, room creation and live editing are refused
  because the browser's origin does not match. The compose file passes these and the other documented
  settings from `.env` into the container.
* Both containers run with a read only root filesystem and a small `/tmp`. The app image runs as
  `appuser`; only `/app/data` is writable. A newer app file fetched by the updater or uploaded in the
  admin panel is stored in `/app/data/app/theonefile.html`, and the server serves whichever of that file
  and the one built into the image is newer. **Changed 2.1.2**
* The example pins the image to a version tag. Change the tag when you upgrade, `:latest` moves on its
  own.

## Configuration

All settings are configured via the admin panel at `/admin`. On first run, you'll set up an admin account.

Environment values are checked at boot. A bad number, URL or true/false value stops the server with a
message that names the variable, instead of starting with a silent fallback.

### .env

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `10101` | Server port |
| `DATA_DIR` | `./data` | Where settings and room data are stored |
| `REDIS_URL` | | Optional Redis connection for scaling |
| `CORS_ORIGIN` | | Comma separated list of allowed origins |
| `REQUIRE_WS_TOKEN` | `true` | Require WebSocket session tokens. Set to `false` only for trusted local testing |
| `TRUSTED_PROXY_COUNT` | `0` | Number of trusted reverse proxies. Defaults to 0, meaning X Forwarded For is ignored and the real socket address is used. Set this when running behind a reverse proxy so client IPs are read correctly |
| `TRUSTED_PROXIES` | | Comma separated list of trusted proxy IPs. When set, the client IP is the first address that is not in this list |
| `PUBLIC_URL` | | Absolute public origin of this instance, e.g. `https://verse.example.com`. **Wins over `X-Forwarded-Proto` / `X-Forwarded-Host`.** Used to build password reset, magic link, email verification and email change URLs, and as the trusted origin for the same origin (CSRF) check. Set it whenever the browser reaches the instance on an address the server itself cannot see |
| `SKIP_UPDATE` | `false` | `true` stops the Verse fetching the latest app HTML from GitHub on every boot. Downloads are stored in `$DATA_DIR/app/theonefile.html`, never over the file built into the image. `UPDATE_INTERVAL` only governs the recurring fetch, not the one at startup. Set this on any instance that must stay on a pinned build |
| `UPDATE_INTERVAL` | `0` | Hours between app HTML update checks. `0` disables the recurring timer |
| `REDIS_FANOUT` | `false` | `true` (and `REDIS_URL` set) enables cross process room broadcast fan out over Redis pub/sub. Only needed when more than one Verse process serves the same rooms |
| `ENCRYPTION_KEY` | | 64 hex chars (`openssl rand -hex 32`). Leave unset outside production mode and a random key is generated into `$DATA_DIR/.encryption_key` (mode 0600) and reused, so keep `$DATA_DIR` on a persistent volume. **Turning on production mode while this is unset makes the server refuse to boot.** |
| `WS_IDLE_TIMEOUT` | `120` | Seconds a WebSocket may go silent before it is reaped, clamped to 90-255 (Bun caps it at 255). The browser client sends a `ping` heartbeat well inside this window, so an idle but present tab is never dropped; a half open socket is |
| `MAX_ROOM_CONNECTIONS` | `64` | Maximum simultaneous WebSocket connections to a single room; further joins are refused. `0` disables the cap |
| `DEBUG_OIDC` | `false` | Enable OIDC debug logging (dev only) |
| `OIDC_CLOCK_SKEW_SECONDS` | `120` | Seconds of clock difference allowed when checking OIDC ID token times |
| `SMTP_DEBUG` | `false` | `true` logs the full SMTP conversation. **Development only**, the transcript includes recipient addresses. The AUTH exchange itself is masked either way |
| `SMTP_ALLOW_LOOPBACK` | `false` | `true` lets the admin SMTP test reach a mail server on loopback, for a local relay. Off by default so the test can't be used to probe the server itself **NEW 2.1.1** |
| `ADMIN_EMAIL` | | With `ADMIN_PASSWORD`, creates the first admin account at boot if no admin exists. When `ADMIN_EMAIL` is set, `ADMIN_PASSWORD` is only used for this and no longer locks the instance **NEW 2.1.2** |
| `ADMIN_PASSWORD` | | Without `ADMIN_EMAIL`: the old instance password lock. With `ADMIN_EMAIL`: the bootstrap admin password, at least 8 characters |
| `BACKUP_KEY` | | Turns on automatic backups (every 24 hours unless changed) and encrypts the JSON backup file with AES 256 GCM using this key. The database snapshot next to it is not encrypted, see below. Keep it safe: an encrypted backup cannot be restored without it. At least 16 characters **NEW 2.1.2** |
| (backup files) | | Each backup also writes a full database snapshot (`backup_<time>_<id>.db`, made with SQLite `VACUUM INTO`) and links the uploaded 3D assets into `backup_<time>_<id>_assets/` next to the JSON file. Restore a whole server by stopping it and putting that `.db` file and assets folder back in place. The snapshot holds every table and is not encrypted, so it gets the same file permissions as the live database. Scheduled backups run once the interval has passed since the last one, even across restarts **NEW 2.1.2** |
| `BACKUP_ENABLED` | `true` when `BACKUP_KEY` is set | `false` keeps encryption but stops the automatic timer |
| `BACKUP_INTERVAL_HOURS` | `24` | Hours between automatic backups when `BACKUP_KEY` is set |
| `BACKUP_RETENTION` | `7` | Automatic backups to keep when `BACKUP_KEY` is set |
| `LOG_FORMAT` | `json` when `NODE_ENV=production` (the Docker image), else `text` | `json` writes one JSON object per line with `ts`, `level`, `tag`, `msg` and `requestId`. Every response carries an `X-Request-Id` header, and an incoming one is reused **NEW 2.1.2** |
| `METRICS_TOKEN` | | Bearer token for `GET /metrics` (Prometheus) and the full `GET /api/health`. Admin sessions and API keys with read permission work too **NEW 2.1.2** |
| `CSP_STRICT_REMOTE` | `false` | Room pages may reach any http or https host by default, which live status checks and favicon checks need. Set `true` to limit images to the icon CDNs and requests to `https://cdn.jsdelivr.net` **NEW 2.1.2** |
| `CSP_IMG_HOSTS` | (any http or https host) | Space or comma separated https origins rooms may load images from. Setting it overrides the default and `CSP_STRICT_REMOTE` for images. `https:` allows any https host **NEW 2.1.2** |
| `CSP_CONNECT_HOSTS` | (any http or https host) | Space or comma separated https origins rooms may send requests to. Setting it overrides the default and `CSP_STRICT_REMOTE` for requests. Status checks only reach hosts in this list **NEW 2.1.2** |
| `PROBE_ALLOW_OWN_SUBNETS` | `false` | Inside a container, server side probes and discovery refuse the container's own networks and loopback. Set `true` when the container uses host networking and your LAN is its own network. Admins can also limit probing to administrators in the dashboard **NEW 2.1.2** |
| `WS_MAX_SOCKETS_PER_IP` | `30` | Live WebSocket connections allowed at once from one IP **NEW 2.1.2** |
| `WS_CONNECTIONS_PER_HOUR` | `600` | New WebSocket connections per IP per hour |
| `WS_BYTES_PER_SEC` | `8388608` | Per socket inbound byte budget |
| `WS_STATE_BYTES_PER_SEC` | `2097152` | Per socket and per user byte budget for room state frames |
| `REDIS_PASSWORD` | | Used only by the example compose file to protect Redis |
| `SCENE3D_CODE_TTL_DAYS` | `90` | Age at which an orphaned portable 3D scene snapshot (`3d:<code>`) whose room no longer exists is garbage collected. `0`, `off`, `false`, `no`, `disabled` or `never` turns it off; anything unparseable falls back to 90, so a typo cannot silently stop maintenance |

### Instance settings (admin panel)

These live in the database, not the environment, and are changed under **Settings** in the admin
panel.

| Setting | Default | Description |
|---------|---------|-------------|
| `publicUrl` | | The same value as `PUBLIC_URL`. Validated at save time: http/https only, bare origin, no path, query, fragment or `user:pass@`. The environment variable wins when both are set |
| `enable3d` | `true` | Master switch for **Enter 3D**. When off, the 3D script is not injected and every 3D route (`/collab-3d.js`, `/vendor/three/*`, the scene endpoints and the asset store) returns 404 |
| `maxAssetsPerRoomMB` | `200` | Per room ceiling on stored 3D asset bytes (uploaded images and `.glb` models). `0` means unlimited |
| `maxAssetsTotalGB` | `5` | Instance wide ceiling on stored 3D asset bytes. `0` means unlimited |
| `maxRoomSizeMB` | `50` | Per room topology size cap, 1-64 |
| `maxGuestRoomSizeMB` | `5` | Size cap for rooms created or grown by guests (not signed in) **NEW 2.1.1** |
| `maxGuestRooms` | `300` | How many guest created rooms can exist at once **NEW 2.1.1** |
| `maxRoomsPerInstance` | `1000` | Total room limit for the instance. Was unlimited before 2.1.1 **NEW 2.1.1** |
| `maxTotalRoomStorageMB` | `4096` | Total room storage limit for the instance **NEW 2.1.1** |

Orphaned assets are swept on a 6 hour timer with a 24 hour grace period measured from the moment
they stopped being referenced, and an asset a portable `3d:<code>` snapshot still names is never
reaped. **Sweep assets now** in the admin panel runs it on demand.

#### After a deploy: hard refresh

The collaboration and 3D scripts are versioned by their content, not by a query string, so a
browser tab left open across an upgrade keeps running the old ones. **Reload every open room tab
after deploying.** A stale 3D client that tries to save its scene in the old format is answered
with a conflict, stops saving and shows a red "reload the page" banner rather than overwriting
anyone's work, which is the safe outcome but is also a dead tab until it is reloaded.

#### HTTPS deployments: read this

The server decides whether a request arrived over HTTPS from its *external origin*, and that
is what sets the `Secure` flag on session cookies. Behind a TLS terminating reverse proxy the
request the server actually sees is plain HTTP, so unless you tell it otherwise it will issue
session cookies **without `Secure`**.

Set **one** of the following:

* `PUBLIC_URL=https://verse.example.com`, the explicit, recommended option. It is also
  immune to a forged `X-Forwarded-Host`, which is why it outranks the forwarded headers.
* `TRUSTED_PROXY_COUNT=1` (or `TRUSTED_PROXIES=...`), then, and only then, the server
  believes `X-Forwarded-Proto` / `X-Forwarded-Host`. Use this only if your proxy strips
  client supplied `X-Forwarded-*` headers before adding its own.

Getting this wrong also affects client IP attribution (rate limits and lockouts collapse onto
the proxy's address) and the origin used for password reset / magic link / email verification
URLs.

### TheOneFile_Verse Features
* **Current Version 2.1.2** Room roles, invite links, lighter sync and a further security additions
  * See [changelog](changelog.md) for the full list of changes

#### Core Collaboration
* Realtime sync via WebSocket
* Field level merging on the server, so two people editing at once never overwrite each other and a stale copy can never undo someone else's work **NEW 2.1.0**
* Undo and redo only revert your own changes **NEW 2.1.0**
* Realtime chat per room; the last 100 messages are kept in memory while the room is active and are cleared when the server restarts or a few minutes after everyone leaves
* Typing indicators, message replies, @mentions
* Emoji picker and sound notifications
* Real time multi user cursor engine with smooth transitions
* Room based sessions with optional passwords
* Auto destruct rooms (time based or when empty) with countdown display
* Guest access controls per room
* Owner, editor and viewer roles per room, plus invite links with a role **NEW 2.1.2**
* Only the changes travel on every edit, so big rooms stay fast **NEW 2.1.2**
* The same person in two tabs works properly **NEW 2.1.2**
* All the functions of TheOneFile_Networkening

#### Enter 3D: a walkable, editable, multiplayer 3D view

![Orbiting a rack room in 3D (beta)](https://raw.githubusercontent.com/gelatinescreams/The-One-File/refs/heads/main/assets/clips/verse-3d-orbit.gif)

| Walk it in 3D (beta) | VR (alpha) |
|:---:|:---:|
| ![Walking through the rack room in first person](https://raw.githubusercontent.com/gelatinescreams/The-One-File/refs/heads/main/assets/clips/verse-walk.gif) | ![Both eyes of a VR session in the rack room](https://raw.githubusercontent.com/gelatinescreams/The-One-File/refs/heads/main/assets/clips/vr-view.gif) |
| | *Recorded in desktop Chrome with the WebXR API Emulator* |

![The 3D view with its hotbar and side panel](https://raw.githubusercontent.com/gelatinescreams/The-One-File/refs/heads/main/assets/screens/verse-3d-ui.jpg)

* **Enter 3D** button in every room turns the 2D map into a walkable 3D space (Minecraft style controls, Roblox style visuals). Orbit, first person walk, gamepad, and **WebXR VR** on an HTTPS instance
* Everything the 2D map has is rendered and **editable in 3D**: nodes, racks with U mounted devices, wires with the real 2D routing, walls, zones, text, images, per node elevation, per wall height, per edge burial
* **Procedural device models by node type**, server, router, switch, firewall, workstation, laptop, phone, printer, camera, access point, NAS, cloud, plus the node's own web icon extruded from its SVG into real geometry. Both are viewer side toggles
* **Multi select**, shift click, shift drag marquee, `Ctrl/Cmd+A`, group drag and group delete, all as a single undo step
* Minecraft style hotbar and inventory for placing real network elements and furniture
* Live multiplayer: avatars, scene edits broadcast as ops, 3D users show up in the 2D cursor layer as a labelled diamond
* **Per document tab 3D scenes** with optimistic concurrency, so two people with 3D open no longer overwrite each other
* Uploadable images and `.glb` models via a content addressed asset store, with per room and instance wide quotas
* **Portable `3d:<code>`**, the exported One File carries an inert token, and importing it back into a Verse re materialises the 3D world
* **WebXR VR** tested on Quest 3: controller pointing and select, place items, squeeze to teleport, thumbstick movement **NEW 2.1.0**
* **Smooth VR** on Quest 3 at the headset's full frame rate, labels sized for VR, and real world sizes for people, racks and devices in 3D and VR **NEW 2.1.1**
* Turn the whole feature off instance wide with the `enable3d` admin toggle

#### Full User Account System
* User registration with email verification
* Secure password login with Argon2id hashing
* Two factor authentication (TOTP) with backup codes **NEW 1.7**
* Email change with verification **NEW 1.7**
* Magic link login (passwordless authentication)
* Session management with device tracking
* Multiple active sessions per user
* Account settings: edit your profile, change your password, see your active sessions and sign out one or all of them **NEW 2.1.0**
* Account lockout protection

#### Single Sign On (SSO/OIDC)
* Sign in with Authentik, Google, GitHub, Microsoft, or any OIDC provider
* Link multiple SSO providers to one account
* Auto account linking by email
* Configurable per provider settings
* Full OIDC spec compliance (JWT algorithm mapping, discovery validation, sub claim enforcement)
* Post login redirect persistence across SSO flows
* Secure account linking re verification

#### Real PING
* Overrides built in TheOneFileNetworkening "HTTP PING" with real server side methods
* New probe types: ICMP ping, TCP port check, HTTP/HTTPS, DNS and Multi Probe (all combined)
* Custom user ports
  
#### Network Discovery

![Network Discovery listing found hosts, their open services and icons](https://raw.githubusercontent.com/gelatinescreams/The-One-File/refs/heads/main/assets/screens/verse-discovery-table.jpg)

* Added "Discover Network Hosts" button to settings panel under Auto Status Checking section (at the bottom)
* Full subnet discovery with CIDR range input and preset common ranges
* Multiple range support
* Port scanning on discovered hosts across 70+ common ports covering infrastructure and self hosted services (more soon)
* Custom user ports
* Export hosts to canvas as nodes and racks with all scanned and edited information
* Admin only mode and public range restrictions available in Admin settings

#### Popular Service + selfh.st/icons Detection
* Reverse DNS hostname resolution
* NetBIOS name resolution (Windows network names)
* mDNS / Avahi multicast DNS resolution
* HTTP server header detection (Server and X Powered By)
* SNMPv2c system name and description queries with configurable community string
* Automatic port to service mapping for 70+ common ports
* Automatic icon detection and assignment for 70+ services via selfh.st icons
* Smart icon tagging via popular ports
* Self hosted media: Plex, Jellyfin, Emby, Sonarr, Radarr, Lidarr, Prowlarr, Bazarr, Overseerr, Tautulli, Ombi, Navidrome, Audiobookshelf, Komga, Jackett, Calibre web
* Automation and IoT: Home Assistant, Node RED, ESPHome, n8n
* +tons more

#### DNS Detection
* Hosts running port 53 are probed further:) to identify the DNS software
* AdGuard Home detected via /control/status endpoint (should work with password protected instances)
* Pi-hole detected via /admin/api.php (v5) and /api/ (v6), (should work with password protected instances)
* Technitium detected via port 5380 presence

#### Docker Detection
* Looks for docker api, dockge, portainer etc
* "Deep Scan" button will popup next to host
* This will scan the host more indepth for containers running though docker IF api is not available
* Docker container names from "Deep Scan" are also added as tags
  
#### Automated Service Tagging
* Services column in Network Discovery table shows tags that will be saved with the host
* Named services (Jellyfin, Grafana, Dockge, etc.) automatic detection
* Generic port detection (Port 3003, Port 8810, etc.)
* Docker container names from "Deep Scan" are also added as tags

#### Email System
* SMTP configuration with TLS/STARTTLS support
* Email verification on signup
* Password reset via email
* Magic link authentication
* Room invitation emails when a room owner adds a member by email (needs SMTP and `PUBLIC_URL`)
* Customizable email templates
* Email delivery logging
* Multiple SMTP configurations supported

#### Admin Dashboard

![The admin dashboard rooms tab](https://raw.githubusercontent.com/gelatinescreams/The-One-File/refs/heads/main/assets/screens/verse-admin.jpg)

* Full user management (create, edit, deactivate, delete)
* Role based access control (admin, user, guest)
* OIDC provider configuration
* SMTP configuration management
* Email template customization
* Comprehensive audit logging
* Activity logs per room
* Email delivery logs
* System settings management

#### Security & Protection
* **Server side edit authorization**, every room connection resolves a role (owner, admin, editor, guest, viewer) from its session token, and every mutating message is checked against it. A view only room is enforced by the server, not by the client, and the **same gate covers the HTTP write paths** so it cannot be bypassed by posting the payload directly
* **CSRF protection** on every state changing endpoint, with cookie bound tokens (double submit) plus a same origin `Origin`/`Referer` check
* **Subresource Integrity (SRI)** on every script the server injects into a room page, digested from the exact bytes served
* Strict per page Content Security Policy (no external scripts, no WASM), the room CSP is what protects users from XSS in user injected content. By default room pages may load images from and send requests to any http or https host, which live status checks need; set `CSP_STRICT_REMOTE=true` to limit them to the icon CDNs
* Host header poisoning protection: forwarded headers are only believed behind an explicitly trusted proxy, and an operator set `PUBLIC_URL` outranks them
* Bounded request bodies on every route, including chunked uploads that a `Content-Length` check cannot see
* Per room and instance wide storage quotas for uploaded 3D assets, with a grace period garbage collector
* Per room WebSocket connection cap, idle timeout with a server advertised heartbeat, and per message type rate limiting
* AES 256 GCM encryption for all secrets (including TOTP secrets and backup codes)
* PBKDF2 key derivation (600,000 iterations), derived once per salt and cached **Enhanced 1.7**
* Argon2id password hashing
* TOTP two factor authentication (RFC 6238 compliant) **NEW 1.7**
* Secure HTTP only cookies with proper autocomplete attributes
* SameSite cookie policy
* HSTS headers on all responses
* WebSocket session tokens
* WebSocket connection rate limiting per IP
* IP based rate limiting
* Email rate limiting
* Configurable trusted proxy support with environment variable overrides, now also in the admin panel **Enhanced 2.1.0**
* Custom admin path (security through obscurity but not everyone likes the default)
* Constant time token comparison with length padding
* SSRF protection on webhook URLs, checked by DNS at save and send time with redirects off **Enhanced 2.1.1**
* Automatic admin token cleanup
* Full HTML entity escaping on all user generated content
* Shared map text is sanitized and then checked with a real HTML parser before anyone sees it **NEW 2.1.0**
* Network probes require a signed in user **NEW 2.1.0**
* Network probes only reach devices that are on that room's map, with an hourly budget per user **NEW 2.1.1**
* Password reset and magic link emails only ever use `PUBLIC_URL`, and refuse to send without it **NEW 2.1.1**
* Magic link and SSO sign in ask for the two factor code when it is turned on **NEW 2.1.1**
* Room ids, colours and recordings are shape checked on the server so they can't carry scripts **NEW 2.1.1**
* Disabled or demoted users and old room passwords lose access immediately, including open connections **NEW 2.1.1**
* Guest room size, guest room count, total rooms and total storage limits **NEW 2.1.1**
* First run setup needs a one time token from the server log **NEW 2.1.2**
* Sockets that haven't signed in can only send a tiny sign in message, and every connection has a message budget **NEW 2.1.2**
* Room pages allow no inline scripts **NEW 2.1.2**
* Uploaded 3D assets are only served to people who can open the room **NEW 2.1.2**
* Read only app code in the container, and the server checks its settings at boot **NEW 2.1.2**
* CRLF injection prevention in email headers
* STARTTLS downgrade protection
* File upload size limits
* Generic error messages to prevent user enumeration

#### Responsive & Mobile
* Full responsive design across all pages (landing, auth, admin dashboard)

#### Room roles and sharing **NEW 2.1.2**
* Every room has members with a role: owner, editor or viewer. The creator and admins are always owners
* A room default role (editor or viewer) applies to everyone else, guests included
* Invite links carry a role and expire. Make them, and manage members, from **Members and Sharing** in
  the room menu. **Revoke All Links** kills every outstanding link
* Viewers can watch, chat and follow along live; their edits are refused by the server

#### Monitoring **NEW 2.1.2**
* `GET /metrics` in Prometheus format: sockets, users, active rooms, send buffer backlog, Redis fanout
  publishes and latency, the room write queue, event loop delay, HTTP request count and the time spent on
  each room edit
* JSON logs with a request id on every line written while handling a request

#### Rate Limiting
* Endpoint rate limiting (configurable window and max attempts)
* Email action rate limiting (signup, password reset, magic link)
* WebSocket token bucket rate limiting per message type

#### Authentication Modes
* Open registration
* Approval required (new accounts wait for an admin to approve them) **NEW 2.1.0**
* Email verification required
* OIDC only (SSO required, admins can still use a password)
* Invite only, backed by a real invite mechanism: `GET`/`POST /api/admin/invites` and `DELETE /api/admin/invites/:id`. Codes are 192 bit, stored hashed, returned in the clear exactly once and consumed atomically. Manage them on the Authentication tab
* Closed (no new registrations)
* Guest room access controls

#### Full Api System [api.md](api.md)
* REST API with authentication
* API key management with read, write (rooms, backups, asset sweep) and admin permissions **Enhanced 2.1.0**
* Webhook notifications for events
* Invite management endpoints, a manual asset sweep, and 3D scene endpoints

#### Multi Process / Cluster Mode (optional)
* Set `REDIS_FANOUT=true` (with `REDIS_URL`) to run more than one Verse process behind a load
  balancer serving the same rooms. Room broadcasts are mirrored over Redis pub/sub, room and
  instance access tokens are shared, and the joiner's user list merges the cluster roster
* Edits made at the same time on different servers are merged field by field, and every server saves
  the merged result, so nobody's change gets wiped out by another server's copy **NEW 2.1.2**
* Auto destruct is cluster aware: a room is never deleted because one replica happens to be empty,
  and an unknown presence count is treated as "do not delete"
* `GET /api/health` reports `cluster: { redisConnected, fanout, instanceId }` to an operator (admin
  session, API key or `METRICS_TOKEN`) so you can tell one replica from another. Anonymous callers
  only get `{ "status" }`
* Leave it off for a single process deployment, everything is a hard no op and behaviour is
  identical to before

#### Backup & Recovery
* Set `BACKUP_KEY` and daily encrypted backups are on with no further setup
* Manual and automatic backups
* Configurable backup intervals
* Backup retention policies
* One click restore. Restore reads the file in pieces, so even very large backups come back without
  loading everything into memory **NEW 2.1.2**
* Backups write rooms a bit at a time and take the database snapshot on their own thread, so the
  server keeps answering while they run **NEW 2.1.2**
* Each restored room keeps its default role, view only lock and members **NEW 2.1.2**

## How It Works
1. Server fetches the latest TheOneFile Networkening HTML from GitHub on startup or upload your own custom template. Either one is kept in the data folder, and the server uses whichever is newer, that or the one built into the image.
2. When users create or join rooms, the HTML is served with collaboration scripts injected.
3. All edits sync in realtime via WebSocket.
4. Data can be saved in the room and can be export into a fully editable and portable version of The One File.
5. Or data can be exported in all popular editing formats.
6. Bring it back later and import the HTML, CSV, JSON, or MD right back into your TheOneFile_Verse room.