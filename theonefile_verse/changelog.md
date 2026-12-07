### TheOneFile_Verse changelog

**12/7/26 Theonefile_verse 2.1.2** : **Room roles, invite links, lighter sync and a hardened server**

* **Heads up before you update**
  * First run setup needs the one time token printed in the server log, or set `ADMIN_EMAIL` and `ADMIN_PASSWORD`
  * The example compose changed a lot. It publishes on `127.0.0.1:10101` (point your reverse proxy at it), needs `REDIS_PASSWORD` in `.env`, runs read only and is pinned to `2.1.2`. Change the tag when you upgrade
  * Behind https, set `PUBLIC_URL` and `TRUSTED_PROXY_COUNT=1` in `.env`. (The compose now actually passes them in!)
  * App updates from GitHub and app files uploaded in the admin panel now live in `/app/data/app`, not inside the image
  * Logs are JSON in Docker. `LOG_FORMAT=text` for the old ones
  * Bad environment values now stop the server with a clear message (thanks to tiersraw43)
  * The database upgrades itself on start, back to 1.4
  * The client now sends its ws token when the socket opens. Sockets without one are refused, so update the app and server together
  * Discovery and deep scan need a signed in user who can edit the room
  * Probes and discovery refuse loopback, link local and the server's own networks. `PROBE_ALLOW_OWN_SUBNETS=true` for host networking

* **Rooms and Sharing**
  * Owner, editor and viewer roles per room, managed from **Members and Sharing** in the room menu
  * Invite links with a role and an expiry, revoke them all in one click. Guests who joined with a revoked link lose that access right away
  * Default role per room, guests included
  * Room invitation emails when an owner adds a member by email
  * Deleting a room disconnects everyone in it and tells them, instead of letting them keep editing a room that is gone
  * If someone else picks what the room maps while your welcome screen is open, it closes instead of letting Start flip the whole room back to Network

* **Faster**
  * Refactored how changes are sent and saved on edit, so big rooms stay fast
  * Each edit in a big room costs about a quarter of what it did. A 3 MB room went from about 930 ms to about 200 ms per edit
  * Big rooms no longer reparse the whole map on every message
  * Room lists, exports and backups don't load every map at once

* **Backups**
  * Encrypted daily backups when `BACKUP_KEY` is set
  * Backups also write a full database snapshot and the 3D assets, and run on time across restarts
  * FIXED: Backups no longer freeze the server, and restore reads big files in pieces instead of all at once
  * Backups keep each room's default role, view only lock and members

* **Prometheus**
  * `/metrics` for Prometheus, protected by `METRICS_TOKEN`, with event loop delay and time per room edit
  * Request ids on every response and log line
  * Log retention setting, 90 days by default
  * "Probing For Admins Only" switch in the dashboard
  * Running more than one server (`REDIS_FANOUT`)? Edits made at the same time on different servers are now merged instead of one wiping out the other
  * Shutdown lets running requests finish and closes rooms cleanly
  * Assets support ETag and Range requests

* **Security**
  * Fixed an issue where one crafted message could freeze the whole server for minutes
  * Guest messages far over the size limit are refused before any work is done on them
  * Sockets that haven't signed in can only send a tiny sign in message. Every connection has a message and byte budget, and one IP can hold 30 at once
  * Signing out everywhere, a password reset or a disabled account now closes that person's open rooms
  * Viewers can't start network discovery or deep scans
  * Adding members by email is rate limited, and each address gets a limited number of invitation emails
  * A plain sign up never becomes admin by itself
  * Uploaded 3D assets are only served to people who can open the room, and are no longer cached publicly
  * Without a ws token, a connection can't pick its own user id
  * Guests can't replace a whole room bigger than the guest limit
  * Room pages allow no inline scripts, and room content can't carry handler attributes
  * `/api/health` only says ok to anonymous callers
  * Redirects carry the security headers
  * Containers run with a read only root, and the Redis password stays out of the process list
  * Saving settings no longer brings back old auth modes, revoked invites or view only states, and invite links survive a restart
  * Read only API keys can't see the invite signing key
  * Magic links sign in from a confirm page, so mail scanners can't use them up
  * Reset and magic link replies take the same time whether or not the account exists
  * Register needs a same origin request
  * HSTS on every HTTPS response, Secure on room cookies over HTTPS
  * Database files are readable only by the server
  * IPv6 rate limits apply per /64
  * Images only publish after the checks pass
  * Sign in provider requests time out after 10 seconds

* **Bug Fixes**
  * The same person in two tabs works. Both tabs load, and closing one no longer drops you from the room (thanks @ariespeers)
  * Busy rooms always save within 5 seconds
  * Live status checks work inside rooms. `CSP_STRICT_REMOTE=true` to lock them down
  * An admin turning view only on or off updates everyone in the room right away
  * Exported files no longer try to load Verse scripts
  * A crash exits with an error code so Docker restarts it
  * Resync requests are limited, and Redis no longer gets a copy of every save
  * Errors return JSON with the request id instead of a bare 500
  * SSO sign in for an email that already has an account says so
  * Logout clears both cookies
  * Unknown paths return 404, and HEAD requests work and report the right size
  * Timed out discovery tools are stopped, and results reach whoever is in the room
  * Secret encryption no longer spends 280 ms per email or TOTP sign in
  * Updates from GitHub are checked, size limited and time out
  * The ws token limit is per user and higher
  * The start up log explains when `ADMIN_PASSWORD` without `ADMIN_EMAIL` is locking the whole instance

**11/11/26 Theonefile_verse 2.1.1** : **Locked down, custom racks, smooth VR and quieter logs**

* **Heads up before you update**
  * Password reset and magic link emails now only use your `PUBLIC_URL`. If it isn't set they won't send at all. Set `PUBLIC_URL`!
  * New limits for guests and storage, see Security below. All of them can be changed in admin settings

* **The One File 4.2.1 included**
  * Custom rack sizes, front and rear side by side, 0U side rails, connection labels, snap to grid, custom canvas size, tidy layout, bulk edit, multi copy and paste, duplicate tabs and much more. All of it syncs live between everyone in the room
  * See the main [changelog](../changelog.md) for the full list

* **VR**
  * Runs at the headset's full frame rate on Quest 3. The corporate demo went from 34 fps with a third of frames dropped to 87 fps on a 90 Hz headset with under 1% dropped
  * Static parts of the scene are combined into far fewer draw calls while you are in VR (1170 down to under 300 per frame)
  * Labels have a real world size, face you, grow a little with distance so they stay readable, fade out when you get close and hide when far away. They no longer show through racks and walls
  * You start just in front of your map instead of inside it, so no label fills your view when VR opens
  * Pressing the trigger or grip no longer freezes VR when the controller points at a label

* **3D and VR sizes**
  * People, racks and devices now have real world sizes: a 42U rack is 2 m tall, a person 1.75 m, and a laptop or desktop device fits on a desk. Racks used to be over 16 m tall and avatars over 2 m
  * Icons on top of shapes are capped at about half a metre
  * Labels in the 3D view shrink as you zoom in and fade when the camera is right on top of them, so they no longer cover what you are looking at
  * The page behind the headset checks for changes less often while you are in VR

* **Rooms**
  * Fixed a loop where every open room kept resending its icons to the server and redrawing the whole map about twice a second, even with nobody editing. Icons now stay on each device

* **3D**
  * The edit book takes any rack size, won't shrink a rack below its mounted devices, and tells you why
  * The node book has rack, U position, U height, face and mounting fields with the same checks as 2D, and shows your layer names instead of layer1 to layer4
  * 0U side rail and rear devices are drawn in 3D, and connections to racked devices are drawn from the rack
  * Custom canvas sizes up to 20000 x 15000
  * Images from other websites are not loaded into 3D
  * The hotbar table now shows a table icon

* **Security**
  * Password reset and magic link links can no longer be pointed at another website by a faked request
  * Magic link and SSO sign in now ask for your two factor code when you have it turned on
  * Room data is checked on the way in and out, so ids, colours and recordings can't carry scripts to other users
  * Status checks only reach devices that are on that room's map, only for people who can open the room, with an hourly budget per user
  * Guest rooms are capped at 5 MB each and 300 in total, with an instance room limit of 1000 and a 4 GB total storage limit
  * Disabled or demoted users lose access right away, and changing a room password drops guests and old access
  * Only the owner or an admin can cancel a scan, and scans are tied to rooms you can open
  * Webhooks and the SMTP test refuse private and loopback addresses, and webhooks no longer follow redirects
  * The guest join switch now applies to 3D scenes and uploads too
  * Read only API keys can't download backups, and exports hide password hashes and webhook URLs
  * Logins with an unknown email take the same time as real ones, and the update interval is capped at 168 hours
  * Server logs no longer print the Redis password or full webhook URLs

* **Fixes**
  * Forgot password and magic link forms show the real error instead of always saying the email was sent

**11/2/26 Theonefile_verse 2.1.0** : **2d,3d,4d(VR) and much more**

* **Enter 3D (CURRENTLY IN BETA)**
  * Every room has an Enter 3D button that turns the 2D map into a walkable, editable, multiplayer 3D space.
  * Everything on the 2D map is in 3D and editable: nodes, racks with mounted devices, wires with the real 2D routing, walls, zones, text and images.
  * Procedural device models by node type, plus the node's own icon extruded into real 3D.
  * Multi select with shift click, shift drag box select and Ctrl/Cmd+A. Group move and group delete are one undo step.
  * Hotbar and inventory for placing network elements and furniture.
  * Each document tab gets its own 3D scene.
  * 3D users show up in 2D as a labelled diamond.
  * Uploadable images and .glb models with per room and instance wide storage limits.
  * The 3D world travels with the exported One File and comes back when imported as long as its the same server.
  * Touch, keyboard only and reduced motion support.
  * Turn the whole feature off with the enable3d admin setting.

* **VR (CURRENTLY IN ALPHA)**

* **Multiplayer Sync Rebuilt Around Field Merging**
  * Every change now tells the server exactly which fields it touched. The server merges only those and keeps its own copy of everything else, so a stale or echoed copy of the room can no longer revert or delete someone else's work.
  * Fixed rapid edits to the same field being lost.
  * Fixed a freshly placed rack (or anything else) vanishing for everyone when an older copy of the room came back around.
  * Fixed edits made on another tab never reaching the other users.
  * Fixed a client that had edited earlier no longer seeing other users newest edits until reload.
  * Legends, style sets, snapshots, encrypted sections and page settings are merged the same way.
  * New users joining a room now get the latest unsaved state.

* **Undo & Redo Rebuilt for 2d,3d,4d(VR)**

* **Approval Required Sign Up**
  * New auth mode: new accounts wait for an admin to approve them before they can sign in.
  * Pending accounts show a Pending approval badge with Approve and Reject on the Users tab.
  * The old "Registration Required" mode always behaved exactly like Open, so it is moved to Open automatically.

* **Account Settings**
  * Added profile editing (display name and avatar).
  * Added change password. It signs you out everywhere, including current device.
  * Added an active sessions list with "(this device)", per session sign out and Sign Out Everywhere.

* **Admin Panel**
  * Added a Trusted Proxies control (hop count or proxy IPs). It is locked when set by environment variables.
  * Chat, cursor sharing and name change switches are now enforced by the server and hidden in rooms when turned off.
  * Public room creation and the default self destruct settings now apply when rooms are created.
  * New replace room content endpoint for API keys, handy for resetting a public demo room every night. See [api.md](api.md).

* **Fixes**
  * Fixed an error where API keys write permission were not applied correctly.
  * Fixed an error where backup codes did not fit in the 2fa box.
  * Fixed an error in the admin panel where an error would falsly show as saved.
  * Turning on the instance lock without a password, or webhooks without a URL, is refused.
  * Discovery prefix values outside 20 to 32 are refused instead of silently changed.
  * Email templates now fill in {{appName}} and {{actionUrl}}.
  * Missing email (SMTP) setup is now reported on sign up and email change instead of silently dropping the email.
  * Sign In is always visible, even when sign ups are closed.
  * Fixed the ID token max age being rounded down to 0.
  * Fixed rooms with a self destruct longer than about 25 days being deleted the moment they were made.
  * Fixed links gaining a duplicate rel attribute on every save.
  * Fixed the docker compose file failing to start on newer Docker versions.
  * and many more.

* **Security**
  * The probe endpoints now require a signed in user.
  * The HTML sanitizer now repeats until nothing changes, and any output containing markup is checked with a real HTML parser (parse5). If anything outside the allowlist survives, the whole string is shown as plain text.
  * WebSocket connections from another site's page are refused.
  * The instance password is no longer written to the audit log, and password hashes are no longer included in exports or backups.
  * SSO only mode now blocks password sign in for everyone except admins.
  * Display names cannot be empty and avatar URLs must be http(s).
  * The sessions list no longer exposes token hashes.
  * A malformed text item from one user can no longer break the canvas for everyone.
  * and a few more

**6/6/26 Theonefile_verse 2.0.0** : **That 2.0 glow**

* **Thank you to everyone who has/will use. Thank you to everyone who has helped in every way**

* **Security changes for 2.0**
  * WebSocket session tokens are now required by default. A connection no longer joins the room until it has authenticated.
  * **Set REQUIRE_WS_TOKEN=false only for trusted local testing.**
  * NOTE: The encryption key is now written to a protected key file instead of the database. Any key already in the database is moved to the file on first start and removed from the database. ENCRYPTION_KEY still overrides, and production mode still requires it.
  * X Forwarded For is ignored unless a reverse proxy is configured. The real socket address is used by default, so client IP and rate limit identity can no longer be spoofed on a directly exposed instance. Set TRUSTED_PROXY_COUNT or TRUSTED_PROXIES behind a proxy.

* **Server Hardening**
  * Added server side request protection on the probe endpoints. 
  * Probes to loopback, link local metadata (169.254.0.0/16), 0.0.0.0, broadcast, and localhost names are rejected. Private range monitoring of your own network still works.
  * Probe targets given as a hostname are resolved and checks against the block above.
  * Account linking through single sign on now requires the provider verified email to match the account email.
  * OIDC discovery and token endpoints must use https (loopback allowed for local testing).
  * Two factor codes and backup codes are now compared in constant time.
  * The mailer forces certificate verification in production even if insecure TLS was requested. 
  * **The OIDC debug log should be off in production.**
  * WebSockets are rate limited per user in addition to per connection.
  * Email template hardening.
  * Fixed an issue where Redis had repeated error logging when no Redis is configured.
  * Added a security check to custom theonefile_networkening.html templates
  
* **Client Hardening**
  * Bundled DOMPurify locally.

* **Performance**
  * Tuned SQLite for the collaboration workload (WAL with synchronous NORMAL, a busy timeout, a larger cache, and memory mapped reads) for faster writes and no lock contention under concurrent edits.
  * Static scripts and styles are now served gzip compressed with an ETag, so a returning browser revalidates and gets a small 304 instead of re downloading the client each visit.

* **Engineering Maturity**
  * Added as many security checks as I could think of. If you have more, PR is welcome.
  * Added a continuous workflow that runs type checking, lint, tests, plus CodeQL and a Trivy scan.

**4/6/26 Theonefile_verse 1.9.0 Beta 2** : **Production ready hierarchical architecture + fixes**

*Now that most of the core TheOneFile_Verse development is done, I have begun breaking the code into a more production friendly hierarchical structure. This will be completed by 2.0 Stable.*

* **Complete index.ts Refactoring**
  * Broke the monolithic index.ts into a hierarchical module structure
  * 14 route handler files organized by domain (auth, admin, rooms, network, public)
  * Dedicated WebSocket handler

* **Further Production Hardening**
  * Graceful shutdown with SIGTERM/SIGINT handlers
  * Global error handling for uncaught exceptions and unhandled rejections
  * Enhanced /api/health endpoint with database, Redis, and uptime status
  * Database healthCheck() and Redis ping() for component level monitoring
  * Proper cleanup of WebSocket connections, timers, and database on shutdown

* **Reverse Proxy Fixes + Hardening**
  * Fixed all OIDC callback, email verification, and password reset URLs
  * Added a helper to prevent internal origin leakage behind reverse proxy
  * CORS origins now parsed once at startup instead of per request
  * Pre compiled cookie regex for room access checks

* **API Key Authentication + fixes**
  * Fixed validateApiKey() for programmatic access.
  * Bearer token auth with tof_ prefix routes to API key validation, all other Bearer tokens route to session validation
  * Permission enforcement: read, write, and admin permissions checked per endpoint
  * CSRF validation are now skipped for API key requests
  * Audit logs track API key identity for all actions

* **Bug Fixes**
  * Fixed a settings bug where partial settings changes were visible to concurrent requests before validation completed
  * Fixed initializeTheOneFile() not being awaited on startup, which caused first room requests to fail with "room unavailable" before the HTML file finished loading
  * Fixed XSS vulnerability in network discovery icon alt attributes where icon names were not escaped with escapeHtml()
  * Fixed hardcoded /admin redirect in setup and migration pages that broke custom admin path configurations
  * Fixed OIDC email matching not normalizing case before database lookup
  * Static file serving simplified with lookup table
  * All innerHTML usage audited and verified safe with escapeHtml()

**3/26/26 Theonefile_verse 1.8.6** : **Further improvements to Network Auto Discovery scanner/editor one page setup**

*Now that most of the core TheOneFile_Verse development is done, I have begun breaking the code into a more production friendly hierarchical structure. This will be completed by 2.0 Stable.*

* **Network Discovery : Connections**
  * Thanks to [ahmaddxb](https://github.com/ahmaddxb) [#44](https://github.com/gelatinescreams/The-One-File/issues/44)
  * Added connections section to host editor cards
  * Connect discovered hosts to each other or to existing canvas nodes
  * From port and To port added to host editor cards
  * Icon syling added to host editor cards
  * Layer added to host editor cards
  * Notes added to host editor cards

**3/11/26 Theonefile_verse 1.8.5** : **Real ping, mutli network host discovery with selfh.st/icons matching and various other tidbits**

*Now that most of the core TheOneFile_Verse development is done, I have begun breaking the code into a more production friendly hierarchical structure. This will be completed by 2.0 Stable.*

* **Real PING**
  * Overrides built in TheOneFileNetworkening "HTTP PING" with real server side methods
  * New probe types: ICMP ping, TCP port check, HTTP/HTTPS, DNS and Multi Probe (all combined)
  * Custom user ports
  
* **Network Discovery**
  * Added "Discover Network Hosts" button to settings panel under Auto Status Checking section (at the bottom)
  * Full subnet discovery with CIDR range input and preset common ranges
  * Multiple range support
  * Port scanning on discovered hosts across 70+ common ports covering infrastructure and self hosted services (more soon)
  * Custom user ports
  * Export hosts to canvas as nodes and racks with all scanned and edited information
  * Admin only mode and public range restrictions available in Admin settings

* **Popular Service + selfh.st/icons Detection**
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

* **DNS Detection**
  * Hosts running port 53 are probed further:) to identify the DNS software
  * AdGuard Home detected via /control/status endpoint (should work with password protected instances)
  * Pi-hole detected via /admin/api.php (v5) and /api/ (v6), (should work with password protected instances)
  * Technitium detected via port 5380 presence

* **Docker Detection**
  * Looks for docker api, dockge, portainer etc
  * "Deep Scan" button will popup next to host
  * This will scan the host more indepth for containers running though docker IF api is not available
  * Docker container names from "Deep Scan" are also added as tags
  
* **Automated Service Tagging**
  * Services column in Network Discovery table shows tags that will be saved with the host
  * Named services (Jellyfin, Grafana, Dockge, etc.) automatic detection
  * Generic port detection (Port 3003, Port 8810, etc.)
  * Docker container names from "Deep Scan" are also added as tags

**3/4/26 Theonefile_verse 1.8.0** : **Added a few settings, fixed some bugs, annoyances, security and production friendly hierarchical structure**

*Now that most of the core TheOneFile_Verse development is done, I have begun breaking the code into a more production friendly hierarchical structure. This will be completed by 2.0 Stable.*

* **New admin settings.**
  * Added admin setting to set room themes as default. Custom themes from imported versions will also be able to set as default. Thanks to [ahmaddxb](https://github.com/ahmaddxb) [#45](https://github.com/gelatinescreams/The-One-File/issues/45)
  * Added admin setting to show hide admin login link on homepage
  * Added admin setting to force welcome modal to all users even if custom data present

* **Changes + Bug Fixes** 
  * Fixed an issue where custom styles were not being applied after leaving the room
  * Changed QR code library to local library
  * Changed crypto.randomUUID() to oidc.generateSecureToken(32) for room ID creation
  * Backup code login as fallback (single use)
  * Password required to disable 2FA
  * AES 256 GCM encrypted secret and backup code storage
  * Removed all remaining innerHTML references
  * XSS audit passed
  * Added futher error logging to docker logs
  * Tons of security + performance fixes
  
* **OIDC Fixes**
  * Fixed an admin promotion issue when OIDC is the first user registered

* **Redis Fixes**
  * Changed Redis KEYS to SCAN.
  * Added redis.conf with safe limits

* **Docker Fixes** 
  * Added docker resource limits to default compose file

**3/2/26 Theonefile_verse 1.7.0** : *2FA, responsive overhaul, email change, path to stable, further security improvements*

*Now that most of the core TheOneFile_Verse development is done, I have begun breaking the code into a more production friendly hierarchical structure. This will be completed by 2.0 Stable.*

* **Two Factor Authentication (TOTP)**
  * Full TOTP implementation (RFC 6238, HMAC SHA1, 30 second window with ±1 tolerance)
  * QR code setup flow with manual secret entry fallback
  * 10 encrypted backup codes generated on enable
  * 2FA verification on login for both user and admin login pages
  * Backup code login as fallback (single use)
  * Password required to disable 2FA
  * AES 256 GCM encrypted secret and backup code storage
  * 5 minute expiry on pending 2FA tokens with replay prevention

* **Email Change**
  * Request email change with password confirmation
  * Verification email sent to new address
  * Token hash verification pattern (raw token to user, SHA 256 hash stored)
  * Uniqueness check on both request and confirmation
  * 24 hour token expiry

* **Responsive & Mobile Overhaul**
  * Full responsive design on landing page, all 9 auth page templates, and admin dashboard

* **User Settings Modal**
  * New account settings modal accessible from user menu
  * 2FA setup and disable UI with QR code display
  * Backup codes display after 2FA enable
  * Email change form with password confirmation
  * Verification status feedback

* **Security Hardening**
  * Per token 2FA attempt limit (3 maximum) prevents brute force on TOTP codes
  * PBKDF2 key derivation iterations increased from 100,000 to 600,000
  * OIDC email matching defaults to disabled (requires explicit opt in)
  * typeof input validation on all authentication API endpoints
  * typeof validation on profile update fields
  * CSRF validation added to all authenticated endpoints
  * OIDC token values redacted from debug logs
  * Proper autocomplete attributes on all auth inputs (email, current password, new password, one time code)
  * HSTS header now sent unconditionally (removed production mode guard)
  * WebSocket per message deflate compression enabled
  * Trusted proxy count and trusted proxy list configurable via TRUSTED_PROXY_COUNT and TRUSTED_PROXIES env vars

* **Bug Fixes**
  * Fixed registration failing with "Invalid security token" in some instances. (CSRF token was never fetched on landing page)
  * Fixed closeModal throwing error on modals without error elements (settings modal)
  * Fixed error text elements not showing when set via textContent (added not empty CSS rule)
  * Chat input alignment changed from flex end to center
  * Chat emoji changed from text entity to actual emoji character
  * Room creator_id database index added for search optimization

**2/15/26 Theonefile_verse 1.6.0** : **Security hardening, chat overhaul, UX improvements**
* **Security Hardening**
  * Timing safe comparison for legacy password hashes using crypto.timingSafeEqual
  * Length padded admin password comparison to prevent length oracle attacks
  * Full HTML entity escaping on chat messages and usernames (& < > " ')
  * Content Security Policy headers applied to all pages
  * OIDC provider name/type XSS protection with esc() in admin panel
  * PUT method added to CORS allowed methods
  * 50MB file upload size limit enforced before processing
  * Generic error messages on registration and disabled accounts to prevent user enumeration
  * CRLF injection prevention in all email headers (from, to, subject)
  * STARTTLS downgrade now throws error instead of continuing in plaintext
  * Template subject variable CRLF sanitization

* **Chat System Overhaul**
  * Chat message persistence sffrf
  * Typing indicators with "user is typing" display
  * Message replies with quoted reference
  * @mention highlighting with notification sound
  * 500 character counter with visual warning
  * Emoji picker with most common emojis
  * Relative timestamps (2m ago, 1h ago)

* **UX Improvements**
  * iOS safe area inset support on collab bar, modals, toasts
  * User avatars with colored initials in user list
  * Connection status indicator (green/yellow/red dot with pulse)
  * Offline/reconnecting banner with manual reconnect button
  * Stacking notification toasts with slide animations
  * Full screen mobile chat at 640px breakpoint
  * Smooth CSS transitions on remote cursors
  * Room expiry countdown display for auto destruct rooms

* **Server**
  * Typing message type with dedicated rate limit (5 bucket, 1/sec refill)
  * Chat history cleanup on room deletion

**2/14/26 Theonefile_verse 1.5.2** : **Auth flow fixes, error logging, version tracking**
* **Auth Flow Fixes**
  * Fixed setup page JavaScript SyntaxError that prevented form submission
  * Fixed missing SetCookie header on /api/setup route
  * Fixed password reset form variable shadowing window.confirm
  * Added defensive semicolons to OIDC button rendering across all forms
* **Error Logging**
  * All server side catch blocks now log errors with tagged prefixes
  * Tags: [Setup], [Login], [Register], [AdminLogin], [API], [Backup], [Update], etc.
* **Infrastructure**
  * Docker entrypoint now handles volume permissions automatically via su exec
  * Database migrations use safe column existence check before ALTER TABLE (BUN FIX)
  * Added /api/version endpoint for build verification
  * Version displayed in startup logs
  * CSRF cookie now includes HttpOnly flag

**2/14/26 Theonefile_verse 1.5.1** : **Fixes and further security hardening**
* **OIDC/SSO**
  * JWT signature verification now correctly maps hash algorithms (SHA 256/384/512) per token header
  * Discovery document validation ensures authorization and token endpoints exist and issuer matches
  * Sub claim enforcement on all ID tokens per OIDC spec
  * Openid scope automatically enforced on all provider configurations
  * Token type validation on token exchange responses
  * Post login redirect persistence across SSO flows
  * Account linking reverification ensures session is still valid before linking
  * Increased entropy in random string generation for required values

* **Security Hardening**
  * Added CSRF token protection on password reset endpoint
  * Constant time token comparison using crypto.timingSafeEqual
  * SSRF protection on webhook URLs (blocks private/internal IP ranges)
  * WebSocket connection rate limiting per IP address
  * IP validation on all rate limited endpoints
  * Automatic admin token cleanup on startup
  * Rate limit store memory management improvements
  * Token revocation on session termination
  * Docker Redis password security via --requirepass
  * Dockerfile now uses non root USER directive

**1/26/26 Theonefile_verse 1.5.0** *The Identity Update* 
* **Full User Account System**
  * User registration with email verification
  * Magic link login for passwordless authentication
  * Session management with device tracking (browser, OS, IP)
  * Multiple active sessions per user
  * Account lockout protection
  * User profile management (display name, avatar)
  * User preferences (theme, email notifications)
  * Self service account deletion

* **Single Sign On (SSO/OIDC)**
  * Sign in with Authentik, Google, GitHub, Microsoft, or any OpenID Connect provider
  * Link multiple SSO providers to a single account
  * Auto account linking by email
  * Configurable provider settings (scopes, display order, icons)
  * Secure encrypted token storage

* **Email System**
  * SMTP configuration with TLS/STARTTLS support
  * Email verification on signup
  * Password reset via email
  * Magic link authentication
  * Room invitation emails
  * Customizable email templates with variables
  * Email delivery logging with status tracking
  * Multiple SMTP configurations supported

* **Enhanced Security**
  * AES 256 GCM encryption for all stored secrets
  * PBKDF2 key derivation (100,000 iterations)
  * CSRF token protection on all forms
  * Secure HTTP only cookies
  * SameSite cookie policy
  * Production mode with HSTS headers
  * WebSocket session tokens for authenticated connections
  * Custom admin path option
  * Configurable trusted proxy support
  * Content Security Policy headers

* **Rate Limiting**
  * Endpoint rate limiting (configurable window and max attempts)
  * Email action rate limiting (signup, password reset, magic link)
  * WebSocket token bucket rate limiting per message type
  * Brute force protection on login attempts

* **Authentication Modes**
  * Open registration 
  * Email verification required mode
  * OIDC only
  * Invite only
  * Closed
  * Guest room join controls

* **Admin Dashboard Enhancements**
  * Full user management (create, edit, deactivate, delete)
  * Role based access control (admin, user, guest)
  * OIDC provider configuration UI
  * SMTP configuration management
  * Email template customization
  * Email delivery logs
  * Auth settings configuration

* **Bug Fixes**
  * Many bug and security fixes. As above and so below

**1/18/26 Theonefile_verse 1.4.0** *From Alpha to Beta status*
*  **New Features**
*  **Database & Storage Migration**
   * Migrated from flat JSON files to SQLite with WAL mode for better performance
*  **Redis Integration**
   * Added Redis support for data with graceful fallback to in memory
   * Rate limiting via Redis with automatic expiration
   * Session token storage with TTL
   * User presence tracking per room
   * Room state caching
   * Pub/sub messaging infrastructure for future scaling
   * Admin Dashboard Enhancements
*  **Full Api System** [api.md](api.md)
*  **New Tabs**
   * Logs tab: View activity logs (joins/leaves) and audit logs (admin actions)
   * Backups tab: Create, download, restore, and delete backups
   * API Keys tab: Create and revoke API keys with granular permissions

*  **New Admin Settings**
   * Toggle chat
   * Toggle cursor sharing
   * Toggle name changes globally
   * Webhooks: Enable webhook notifications with configurable URL
   * Automatic Backups: Enable scheduled backups with interval and retention settings
   * Room search/filter by ID or creator
   * Activity logging (who joined which room, when)
   * Audit logging for all admin actions
   * Backup & Recovery System
   * Manual backup creation via admin panel
   * Automatic scheduled backups with configurable interval (hours)
   * Backup retention policy (keeps N most recent auto backups)
   * One click restore from any backup
   * Export all rooms as JSON with settings
   * API Key System
   * Create API keys with custom names
   * Granular permissions: read, write, admin
   * Optional expiration (days)
   * Last used tracking
   * Revoke keys instantly
   * Webhook Notifications
   * POST notifications to configured URL
   * Events: room creation (with room ID, password status, destruct mode)
   * JSON payload with timestamp
*  **Bug Fixes**
   * Fixed a rare bug affecting custom image persistence
   * Fixed rare instances where images would not be restored on tab change
   * Further Cursor Precision Improvements
   * Polling every 100ms detects canvas state changes
   * Reduced throttle from 50ms to 25ms (20Hz → 40Hz)
   * Various performance and security improvements

**1/17/26 Theonefile_verse 1.3.1** Updated for Image and Notes update

**1/12/26 Theonefile_verse 1.3** Its all coming together now
  * Completely rewrote the cross user mouse logic. It is much more reliable now.
  * Fixed an issue where styles and some variables were not saving across user instances
  * Various bug fixes

**1/6/26 Theonefile_verse 1.2** Flip it and reverse it
  * Fixed an issue where revere proxies did not pick us WSS correctly
  * Fixed an issue where username did not persist in some rare cases
  * various fixes

**1/6/26 Theonefile_verse 1.1** Getting chatty
  * 1.1 gitea bleeding edge version main lined
  * adds instant message chat per room
  * adds duplciate name detection
  * adds real time mutli user cursor engine
  * adds current tab to the users top bar name plate
  * various fixes

**1/6/26 Theonefile_verse intitial upload 1.0**
  * initial upload

