# Security and deployment

## Local demo

The Flask development server defaults to loopback. The two account credentials
shown on the sign-in page are public demo values. Sign-out deletes that browser's
session record. Revoking another browser deletes only the targeted record.
Requests that have already passed session validation can finish. Writes require
the CSRF token issued to the current session, including public account creation.
New-account passwords are stored as Werkzeug hashes. A unique case-insensitive
username constraint prevents duplicates, and existing participant identifiers
and session rows are preserved during startup. Username lookup creates a
contact for the signed-in user and leaves other users’ chat lists private.

The default database and attachment directory are under `instance/`. This avoids
reusing a personal `banksentry.db` or `uploads/`. Session identities and audit
rows are validated server-side on each relevant request.

## Existing databases

A fresh instance works with the demo accounts immediately. If you explicitly
point `BANKSENTRY_DATABASE` to an existing database, startup creates the new tables
beside existing users, messages and historical scan records. Old cookies, device
rows and QR tokens have no authority in the new session table. Startup stops if
the seeded account IDs or phone numbers conflict with existing data.

Legacy messages remain scoped to their existing participants. Older accounts
have no implicit sign-in. Old attachment names, cached scans and URLs are outside
the new lookup, so legacy files require a fresh upload by a current account.
Keep a backup and use a separate release attachment directory. For a tracked
attachment from the earlier release layout, the server can read the original
unprefixed ID-based file in the configured store. Both layouts use the current
byte hash and policy verdict before a receiver can download.

## Deployment configuration

For a private deployment, use a fresh, dedicated database and upload directory,
set `BANKSENTRY_DEMO=0`, `BANKSENTRY_HTTPS=1`, and supply a persistent randomly
generated `BANKSENTRY_SECRET` of at least 32 characters plus separate, strong
`BANKSENTRY_ALICE_PASSWORD` and `BANKSENTRY_BOB_PASSWORD` values of at least 16
characters. Supply values through the environment. The application does not load
`.env` itself. Put a production WSGI server behind a TLS reverse proxy, use one
process for the documented scanner capacity, restrict data-directory access to
the service account, and rate-limit registration, sign-in, username lookups, uploads and downloads at the proxy.
Keep access logs limited to status, method and route names. Request paths,
query strings, cookies and bodies can contain private data. The Docker Compose
file is configured for the local demo.

The prototype assumes trusted local storage and a trusted model bundle.
Joblib loading can execute serialized code, so use the bundled artifact or one
you trained yourself. The application does not protect against a compromised
server or promise generalization to arbitrary malware or future phishing sites.
Run a newly trained bundle in a restarted app so the model digest and loaded
classifier change together.

## QR linking and ordinary files

Linking requests expire after two minutes. The requester has a browser-bound
secret and the signed-in account named in the request must explicitly approve.
Claiming the approved request consumes it and creates a normal, revocable
session. For networked deployment set `BANKSENTRY_PAIRING_ORIGIN` to the
public HTTPS origin. Allow only trusted proxy and host settings.

Ordinary file validation covers format and resource limits. These files are
shown with media previews or document tiles. They receive no malware scan.
Documents always download as attachments.
Only recognized raster images, bounded animations, audio, and video can be
served inline, using the same recipient, SHA-256, and current verdict checks
as downloads. APK and ZIP policy still requires server-side inspection.
