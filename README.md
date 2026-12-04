# BankSentry — Receiver-side attachment protection

BankSentry is a local Flask and SQLite messaging prototype for demonstrating
receiver-side attachment controls. All attachment inspection runs on the server.
A recipient can see what BankSentry inspected, why a verdict was reached, and what happened when the attachment
download was requested. A benign ZIP returns HTTP 200 to the recipient.
A ZIP containing an unsupported executable member returns HTTP 403 with the
reason `unsupported_executable` in the decision log.

![Bob’s chat showing an ordinary photo directly in the message bubble](docs/chat-photo.png)

![Bob’s chat showing an inspected APK with its security details open beside Forward](docs/chat-inspection.png)

Photo in the demo chat provided by [NASA Earth Observatory](https://science.nasa.gov/resource/blue-marble-2002/).

## Windows quick start

Use Python 3.12. In PowerShell, from the project folder:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

The development server runs on `http://127.0.0.1:5000`. Leave its terminal open.

### macOS or Linux

Use Python 3.12. The model bundle is included in the source release.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

## Sign in and open a conversation

**Try the local demo.** Open `http://127.0.0.1:5000` in two browser profiles or
in a regular and a private window. Each demo account opens its seeded peer
conversation on a fresh session. Your selected chat is restored within the
same browser session, and Help Desk remains in the chat list.

| Seeded demo account | Username | Password |
| --- | --- | --- |
| Alice | `alice` | `alice-local-demo` |
| Bob | `bob` | `bob-local-demo` |

**Create your own account.** Select **Create account**, enter your display name,
a unique username, and a password of at least 12 characters. Sign in after the
success message. Your chat list starts empty. Select **Start conversation**,
enter the other user’s exact username, and choose **Open chat**. Usernames are
case-insensitive. Repeat in a separate profile for the other account.

Use **Use Alice** or **Use Bob** to fill the displayed demo credentials. The public Alice and Bob passwords apply only in local demo mode. See
[deployment settings](docs/SECURITY.md) for configuring a private server.

### Two-user attachment walkthrough

1. Generate harmless fixtures with `python demo.py --fixtures instance/demo-fixtures`.
2. As Alice, open Bob’s seeded chat. Choose **Attach → File**, select a file,
   and choose **Open** to send it. The text draft stays in the composer. Repeat for `allowed.zip` and `blocked.zip`.
3. Alice sees the filename and **Sent**. As Bob, open Alice’s chat. Download `allowed.zip` after the card shows **Allowed by policy**.
4. Open the blocked ZIP’s status beside **Forward**, then choose **View decision log** to find its ID and request
   `/api/download/<attachment-id>` in Bob’s session. The server returns HTTP 403.
5. Reopen the decision logs. The allowed ZIP shows an allowed download and the
   other ZIP shows a denial with `unsupported_executable`.

For the same scenario over real HTTP with two cookie jars, run
`python demo.py --verify http://127.0.0.1:5000` while the server is running.
See the [recording script](docs/DEMO_GUIDE.md) for a short walkthrough.

### Link a browser with QR

On the signed-out browser, select **Link a device with QR**, enter the intended
username, and select **Create QR**. Open the displayed URL on a second device
or browser profile already signed in as that user. Review the account name
and select **Approve device**. The original browser claims the session. The
request expires after two minutes and can only be claimed once by that
browser. Use **Connected devices** to revoke the linked session.

For a trusted Wi-Fi demo, set `BANKSENTRY_HOST=0.0.0.0` and set
`BANKSENTRY_PAIRING_ORIGIN` to the reachable URL, for example
`http://192.168.1.20:5000`. Use the same URL on both devices and allow the
local connection through the firewall if needed. The default `127.0.0.1`
only works on the host. Use HTTPS for a private deployment.

### Chat and attachment formats

| Composer action | Supported formats |
| --- | --- |
| File | APK, ZIP, PDF, UTF-8 TXT, DOCX, XLSX, PPTX, and the formats below |
| Gallery | JPEG, PNG, WebP, animated GIF, MP4, WebM |
| Audio | PCM WAV |
| Emoji | Insert an emoji into the current draft |

Selecting a supported file sends it immediately. The limit is **12 MiB**
per file. Images and GIFs can display in chat. Audio and video use browser
playback controls where the browser supports the codec, with a download
link available. Office validation recognizes bounded, macro-free Open XML
packages. The image validator also limits decoded dimensions and animation
frames. APKs and ZIPs use separate receiver-side inspection policies.

### Attachment retention

Chat attachments are durable by default. Existing chat messages and their
audit history remain in place. On upgrade, BankSentry accepts surviving files
at its current or supported legacy ID-based path and uses current receiver
inspection before enabling APK or ZIP downloads. If the bytes cannot be
recovered, the chat asks the receiver to request a resend.

Set `BANKSENTRY_ATTACHMENT_RETENTION_HOURS` to a positive integer to opt
**new uploads** into timed retention. The default is `0`. The store still
enforces its 128 MiB total and 256 attachment limits, with a 12 MiB per-file
limit. Hiding a message affects your own view. Forwarding creates a separate
authorized copy.

### Composer picker

Open the smiley and choose **Emoji** or **GIF**. Search names and keywords,
browse the scrollable emoji categories, choose a skin tone where supported,
or revisit recents stored in this browser. Emoji goes at the cursor in
your draft. The operating system’s emoji input also works in the composer.
The [bundled emoji dataset and notices](static/emoji/README.md) credit Emojibase.

Browse or search animated GIFs, preview one, and confirm with **Send GIF**.
The upload uses the normal authenticated attachment path and keeps the
text draft. Personal GIF upload remains available through **Gallery**.

#### GIF feed setup

Set `BANKSENTRY_KLIPY_APP_KEY` in the server environment and restart
BankSentry to enable KLIPY. Opening the GIF tab loads Trending, typing a
query searches the catalog, and **Load more** retrieves the next page.
BankSentry keeps the key server-side and loads preview and send renditions
from the provider's media URLs. The GIF tab displays provider attribution.
[KLIPY API documentation](https://docs.klipy.com/).

Choose **Local collection** at any time to browse the bundled
[CC0 starter GIFs](static/gifs/README.md). The local collection also appears
when the provider is unavailable or a catalog has not been configured.
It works without internet access while the BankSentry server is reachable.
Search by title or tags such as happy, laugh, thanks, hello, celebrate, or
sad. Use **Clear search** to return to the grid.

With the KLIPY key unset, `BANKSENTRY_GIF_CATALOG` can point to a self-hosted
JSON manifest beside GIFs you have permission to redistribute. Each entry
contains a local filename, display name, search keywords, and attribution.

```json
[
  {"file": "wave.gif", "name": "Wave", "keywords": "hello greeting", "attribution": "BankSentry · CC0"}
]
```

### Message actions

Open an image or GIF for a larger view and the file details. React or Forward
beside a message, or open **More message actions** to reply, copy, save, select
or delete your copy. **Saved messages** in the sidebar searches your own saved
messages and jumps to the original in the conversation.

Use **Select** and the checkboxes to remove several messages from your chat.
This updates your own view and preserves the other participant's copy and
the server's audit evidence. The status beside **Forward** opens inspection
details for incoming APKs, ZIPs and checked URLs. Forwarding an allowed
attachment creates a new message and requires a current verdict for its new
recipient.

## Download boundary

```mermaid
sequenceDiagram
    participant Alice as Alice
    participant Flask as Flask
    participant DB as SQLite
    participant Worker as Static scanner
    participant Bob as Bob
    Alice->>Flask: Upload file
    Flask->>DB: Commit message and attachment ID
    Bob->>Flask: Open chat or request attachment
    Flask->>DB: Validate session and recipient
    Flask->>Worker: Queue bounded scan when evidence is missing
    Worker->>DB: Save versioned evidence and scan event
    Bob->>Flask: Request download by attachment ID
    Flask->>DB: Validate session, recipient and verdict for exact bytes
    Flask->>DB: Commit download decision
    alt Allowed
        Flask-->>Bob: HTTP 200 with file bytes
    else Pending, blocked or unverified
        Flask-->>Bob: HTTP 425 or 403 with reason
    end
```

| Verdict | Meaning |
| --- | --- |
| Checking | Server inspection is pending. A direct download request returns 425. |
| Allowed by policy | The APK score stayed below the threshold or the supported ZIP checks passed. The authorized recipient can download. |
| Blocked by policy | Inspection found a policy violation or the APK score reached its threshold. Download returns 403. |
| Couldn’t verify | Inspection was incomplete, unsupported, or failed. Download returns 403. |
| Attachment unavailable | The stored bytes are missing, expired, or inaccessible. A tracked attachment returns 403. |

## Threat model and scope

| Threat | Control |
| --- | --- |
| Impersonation and stale browser sessions | Password and approved QR sign-in, server-validated 12-hour sessions, CSRF protection, individual revocation |
| File or decision access outside the intended role | SQLite message-to-attachment lookup by exact ID with recipient authorization for files and per-attachment evidence |
| Stale verdict or direct download request | Current SHA-256, declared scan type, policy and model key the evidence. The server authorizes and records before sending the checked bytes. |
| ZIP resource exhaustion or unsafe members | Bounded archive size, directory, member count, compression ratio and APK parser inputs. No filesystem extraction. |
| Misleading URLs | Each recognized HTTP(S) URL is validated and scored. Blocked and invalid values render as text with the reason. |

- **ZIP** checks paths, special entries, type, readability and CRC of files, UTF-8
  text and up to five embedded APKs. Unsupported executables block. Other nested
  formats, encrypted entries and incomplete inspection are unverified.
- **APK** checks archive structure and uses Androguard to extract supported
  manifest and DEX indicators for the Random Forest. Incomplete parsing is
  unverified. Runtime behavior, signature trust and full feature parity are outside scope.
- **Ordinary files** get format and size validation. No malware scan is performed on ordinary files. Browser previews use the same authorization
  and exact-byte check as downloads. PDFs, Office files and text download as
  attachments.
- **URLs** use phishing heuristics on the address. Links that pass can be opened
  by the recipient. Heuristics can miss phishing and flag legitimate sites.
  The application makes no request to the destination.

See [security and deployment](docs/SECURITY.md) and [storage and audit design](docs/ARCHITECTURE.md).

## Model evaluation

The historical row split reported 97.25% accuracy and 99.64% ROC-AUC.
A prior review found that 698 of 1,089 test rows matched a training profile.
The release evaluation groups identical vectors before splitting, fits on
training rows, selects the threshold on validation rows, and reports final
metrics on held-out test rows. With zero overlapping profiles, the 1,194-row
test set yielded **97.24% accuracy**, **98.25% F1**, **99.47% ROC-AUC**,
**4.88% false positives** and **2.22% false negatives**. See [evaluation results](docs/MODEL_EVALUATION.md)
for counts, metrics, limitations and the reproduction command. Runtime APK
parsing covers a subset of the feature table’s indicators and therefore has
limited feature coverage relative to the grouped Drebin holdout.

## Verify and package

```sh
python -m pytest -q
node --check static/app.js
npm ci
npx playwright-core install chromium
npm run test:browser
docker compose up --build
python package_release.py release/banksentry-source.zip
```

The local demo creates its database at `instance/banksentry.db` and stores
attachments in `instance/attachments/`. The original `banksentry.db` and
`uploads/` from earlier builds are separate private data. Place the original
feature CSV at `dataset/drebin.csv` to retrain, or pass its location with
`--dataset`. The included model handles normal startup and inference.

The Docker demo publishes only on loopback and uses a named data volume.
The source ZIP uses an allowlist and excludes local data, environments and old artifacts.
