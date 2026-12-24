# Ausories Gateway Cloud V042 Full — integrated staging release

## Deployment contract

Only `portal.py`, `remote_config.py`, `index.html`, `app.js` and `style.css` are needed in the existing Render repo. No external Python packages. Use existing owner and gateway environment variables from your working instance. Server listens on `PORT` (default 10000), with `/healthz` as health check. Keep the origin exactly `https://ausories-gateway-cloud.onrender.com` (or existing `RENDER_EXTERNAL_URL` if not explicitly set), with no trailing slash. No DNS change now. Do not upload private profiles/passwords to GitHub or add plaintext device tokens to Render environment. TLS terminates at Render, and the gateway continues to verify TLS using the already-tested V038a approach.

This is a single-process, single-instance staging app; do not horizontally scale it. Sessions and throttle counters are in memory. Admin changes, device tokens (hashes only), device assignments and latest snapshots are saved to SQLite. The owner login hash is still in the original environment. User passwords use random salts and PBKDF2-HMAC-SHA256 with 600,000 iterations. Each device has a distinct randomly generated token. Existing schema-1 telemetry credentials and payload remain wire-compatible. Client visibility is enforced server-side on every device-list and latest-snapshot request, not simply by hiding admin UI. Assignment change/removal/reset revoke that client's sessions. Owner mutations require correct session, CSRF and same-origin request. Login rate limits and concurrent hash limits are basic single-instance protection, not a production abuse defense. Activity log records admin changes but is not tamper-proof. Raw passwords/device tokens are not stored or logged. User removal deletes assignments but leaves audit entries. Gateway disable stops ingestion and clears its snapshot; no gateway hardware command is issued.

## Persistent storage and migration

Render's free local filesystem may be reset during redeploy/restart/spin-down. See https://render.com/docs/free and https://render.com/docs/disks. No costs are incurred by this ZIP. You choose whether to stay on free staging or upgrade. For durable single-instance SQLite operation:

1. Back up any existing important state before changing the storage mount or code. If you have authenticated shell access to the running instance, use SQLite's online backup API, e.g. `python -c "import os,sqlite3; from pathlib import Path; s=sqlite3.connect(Path(os.getenv('STATE_DIR','/tmp/ausories_v030'))/'portal.sqlite'); d=sqlite3.connect('/tmp/ausories-backup.sqlite'); s.backup(d); d.close(); s.close()"`. Retrieve the backup securely using your own approved private transfer, not a public download endpoint; it contains private information and hashes. If you cannot retrieve existing state (e.g. ephemeral service), do not proceed with real client data. Use dummy data or re-provision dummy clients.
2. Select paid compute that supports a persistent disk. Attach disk at `/var/data`, set `STATE_DIR=/var/data` in Render. If retaining older state, restore the backed-up `portal.sqlite` to that mount BEFORE first V042 startup on this disk. Do not overwrite a running database. If migrating an already-populated V042 temporary DB, back that up instead. A new empty path starts with only the environment bootstrap gateway (e.g. GW-001). No automatic copy across paths. Keep the existing environment variables unchanged.
3. Start V042. Create dummy user/gateway, restart the service, sign in and verify they remain, then set `STATE_PERSISTENCE_CONFIRMED=1` if desired. This flag is an operator assertion, not a storage detector. No need to set it for ordinary staging tests. Temporary-mode bootstrap disable/rotate is refused to prevent accidental lockout and state resurrection. If you ever rotate GW-001 with persistent storage, its new token hash lives in DB: securely update the bootstrap `DEVICE_TOKEN_SHA256` environment to match the new token hash and change the hardware's private profile, to avoid resurrection of the old token after total database loss. Prefer not to rotate the working bootstrap token at this stage. On every restore or loss of the database, reconcile credentials, assignments and access before connecting real hardware.
4. Regular encrypted backups and recovery exercises, security review, proper production WSGI/ASGI server/reverse proxy rate limiting, monitoring, account password change/invitation flow, MFA for owners, proper tenant lifecycle, security testing and data retention policy are still needed. Do not hand out real client accounts yet. For larger multi-instance hosting switch to a durable managed DB and shared session/rate-limit store.

Migration is one-time and transactional on the same SQLite database path, leaving the old tables intact. It seeds the current `DEVICE_ID` and original environment hash, maps legacy operators to the one gateway they previously saw, and copies a validated legacy snapshot only if it belongs to that gateway. Existing users do not get access to subsequently registered gateways. If rolling back to the old portal, V042 mutations/assignments will not be interpreted by the old single-device app; restoring old access semantics could expose the bootstrap device to old users. Roll back only in isolated dummy staging, or restore backup and independently reconcile permissions; do not simply downgrade live client deployments.

## Scope / hardware compatibility

V042 Full supplements the V042 Admin backend with device-authenticated
periodic sync and versioned remote configuration. Legacy V038a heartbeat
continues to work. The integrated sketch uses ESP32-verified TLS over the
A7670C raw TCP transport; no MQTT. Client settings are scoped to assigned
devices: recipients and SMS template for clients; register mapping for the
owner. Queueing does not send an SMS or imply application. The device
validates the exact base fingerprint and a safe idle event journal before
committing a single revision blob to NVS. The following sync reports
the actual canonical settings for server reconciliation. The PLC handshake
address and communication transport are installer-bound. No SMS send endpoint.

Readings are published about every 60 seconds when healthy, with priority
given to local event SMS. The latest snapshot is marked stale after the
freshness limit; no simulated values are published. Automatic clean retry
uses bounded backoff. Ambiguous modem wire state requires physical power
cycle; invalid clock requires a valid network time/USB resync. The combined
Arduino firmware and Render deployment remain to be verified on hardware.
See START_HERE.txt.

## Developer verification

Run `python test_portal.py` using Python 3.12+; Node `node --check app.js` checks syntax. `test_browser.py` is an optional local Playwright browser smoke test using dummy credentials and a localhost-only test origin; install Playwright and Chromium separately before running (`CHROMIUM_PATH` optionally points to a local Chromium executable). Production HTTPS origin validation remains enabled. Do not deploy these tests. See `TEST_RESULTS.txt` for this build's actual verification and limitations.
