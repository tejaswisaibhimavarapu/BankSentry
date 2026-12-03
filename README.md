# BankSentry — Receiver-side attachment protection

BankSentry is a local Flask and SQLite messaging prototype for demonstrating
receiver-side attachment controls. All attachment inspection runs on the server.
A recipient can see what BankSentry inspected, why a verdict was reached, and what happened when the attachment
download was requested. A benign ZIP returns HTTP 200 to the recipient.
A ZIP containing an unsupported executable member returns HTTP 403 with the
reason `unsupported_executable` in the decision log.

![Bob’s decision log showing a blocked ZIP and denied download](docs/decision-log.png)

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

The public Alice and Bob passwords apply only in local demo mode. See
[deployment settings](docs/SECURITY.md) for configuring a private server.

### Two-user attachment walkthrough

1. Generate harmless fixtures with `python demo.py --fixtures instance/demo-fixtures`.
2. As Alice, open Bob’s seeded chat. Choose **Attach → File**, select a file,
   and choose **Open** to send it. The text draft stays in the composer. Repeat for `allowed.zip` and `blocked.zip`.
3. Alice sees the filename and **Sent**. As Bob, open Alice’s chat. Download `allowed.zip` after the card shows **Allowed by policy**.
4. Find the blocked ZIP’s ID under **View decision log** and request
   `/api/download/<attachment-id>` in Bob’s session. The server returns HTTP 403.
5. Reopen the decision logs. The allowed ZIP shows an allowed download and the
   other ZIP shows a denial with `unsupported_executable`.

For the same scenario over real HTTP with two cookie jars, run
`python demo.py --verify http://127.0.0.1:5000` while the server is running.
See the [recording script](docs/DEMO_GUIDE.md) for a short walkthrough.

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
| Allowed by policy | The APK score stayed below the threshold or the supported ZIP or text checks passed. The authorized recipient can download. |
| Blocked by policy | Inspection found a policy violation or the APK score reached its threshold. Download returns 403. |
| Couldn’t verify | Inspection was incomplete, unsupported, or failed. Download returns 403. |
| Attachment unavailable | The stored bytes are missing, expired, or inaccessible. A tracked attachment returns 403. |

## Threat model and scope

| Threat | Control |
| --- | --- |
| Impersonation and stale browser sessions | Seeded password-based identities, server-validated 12-hour sessions, CSRF protection, individual revocation |
| File or decision access outside the intended role | SQLite message-to-attachment lookup by exact ID with recipient authorization for files and per-attachment evidence |
| Stale verdict or direct download request | Current SHA-256, declared scan type, policy and model key the evidence. The server authorizes and records before sending the checked bytes. |
| ZIP resource exhaustion or unsafe members | Bounded archive size, directory, member count, compression ratio and APK parser inputs. No filesystem extraction. |
| Misleading URLs | One validated HTTP(S) address feeds both the heuristics and the link. Blocked and invalid values render as text. |

- **ZIP** checks paths, special entries, type, readability and CRC of files, UTF-8
  text and up to five embedded APKs. Unsupported executables block. Other nested
  formats, encrypted entries and incomplete inspection are unverified.
- **APK** checks archive structure and uses Androguard to extract supported
  manifest and DEX indicators for the Random Forest. Incomplete parsing is
  unverified. Runtime behavior, signature trust and full feature parity are outside scope.
- **Plain text** checks the UTF-8 format. Documents, images, video and arbitrary
  attachments show an unverified verdict. This is a static inspection demo.
- **URLs** use address heuristics. The application makes no request to the destination.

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
