# Architecture

Flask authenticates a signed cookie against a SQLite session record. The
message ID is also the attachment ID and joins the attachment row to its
message. The direct-message recipient can request file bytes and decision
evidence. Sender responses contain the filename and sent status. The Help Desk
is a private notes chat scoped by owner.

A receiver view or download request queues a static inspection when evidence is
missing or stale. Workers receive a snapshot of the bytes. SHA-256, declared
scan type, policy version and a model bundle digest identify cache entries.
ZIPs use the APK model digest because they can contain APKs. A cache hit still
produces a scan event for the current attachment. Retryable scanner errors stay
out of the cache and may be retried after five seconds via receiver activity.
Completed work leaves the in-memory job table. Scheduling rechecks the
stored verdict while holding the job-table lock, so polling across completion
cannot enqueue a duplicate scan. The attachment verdict and scan
event are written in one SQLite transaction.

The download route reads a bounded snapshot, computes its SHA-256, locates
its current verdict and commits an audit event before returning the same bytes
through an attachment response. Authorized pending attempts return 425, blocked,
unverified and expired attempts return 403, and allowed attempts return 200.
An unauthenticated request returns 401. Unknown IDs and out-of-scope sessions
receive 404 without attachment evidence. The audit view shows the latest 20
events for that attachment. Evidence contains the attachment ID, timestamp,
SHA-256 when available, scan type, detected type, reason codes, verdict, request
outcome and policy and model versions. It excludes account and message data.

Four inspections can run at once per process. A file can be at most 12 MiB.
The private store permits up to 256 active files and 128 MiB total. Files expire
after 24 hours and are removed at startup or on subsequent authorized chat or
upload activity. Startup also removes interrupted writes in the release store.
Tracked uploads from the unprefixed storage layout resolve through the same
message ID. They remain at their original path. By default chat attachments
do not expire. A positive retention setting applies to newly uploaded files.
Missing or expired bytes display **Attachment unavailable** for the receiver.
Verdicts remain available in the bounded audit history after file cleanup.
Cache and audit history are capped at 1,000 and 5,000 entries respectively.

ZIP inspection supports stored and deflated entries. Generic ZIPs allow up
to 200 members, a 128 KiB central directory, and up to five embedded APKs.
APK preflight allows 4,096 entries and a 512 KiB central directory. APK member
paths are case-sensitive. Exact or path-normalized duplicates remain invalid.
Both formats retain the 32 MiB expanded-data and 200:1 per-member ratio limits.
Each APK needs a nonempty manifest of at most 2 MiB and a primary DEX.
At most eight DEX entries totaling 8 MiB and 100,000 method references are
inspected before model inference.
The worker reads entries in memory and never executes them. Static scoring has
false positives and false negatives. Parser isolation and service-level abuse
controls are outside the local demo.
