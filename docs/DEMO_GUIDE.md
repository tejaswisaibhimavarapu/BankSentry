# Recording script

Before recording, start the local demo and generate fixtures with
`python demo.py --fixtures instance/recording-fixtures`. Use two browser profiles
or a normal and a private window. Sign in as Alice and Bob using the seeded
credentials in the [README](../README.md).

| Time | Show | Say |
| --- | --- | --- |
| 0:00 | Alice’s chat with Bob. Choose **Attach → File** and open each demo ZIP. Show Sending… followed by Sent in Alice’s conversation. | “These fixtures contain plain text. The second ZIP has a filename with an unsupported executable suffix.” |
| 0:20 | Bob’s chat with Alice. Show Checking on the receiver, wait for Allowed by policy, then download the allowed ZIP. | “Bob’s view triggers inspection. The allowed ZIP passed the supported checks, and the server returned the same bytes Alice uploaded.” |
| 0:45 | Open the status beside Forward, then show the blocked attachment’s decision log, then open `http://127.0.0.1:5000/api/download/<blocked-id>` in a second tab in Bob’s profile. | “The server denies this request with HTTP 403 even when I open the download URL directly.” |
| 1:05 | Reopen both decision logs. Point out the scan and download entries, reason codes, content hash and policy version. | “Each download attempt is tied to an attachment and to the evidence available when the request was decided.” |

Use the attachment ID shown in the blocked file’s decision log. The browser
Network panel shows the HTTP status. The [demo decision log](decision-log.png) shows the audit fields. For a terminal recording, run
`python demo.py --verify http://127.0.0.1:5000` against the running demo.


## Add ordinary chat and device linking

- From Alice's chat, click **Emoji**, choose an emoji, and send the message.
- Open a PNG or animated GIF via **Attach → Gallery** and a WAV via
  **Attach → Audio**. Bob can preview them and download the uploaded bytes.
- Open a PDF or Office document via **Attach → File**. Bob can download it and
  sees a document tile. Ordinary files receive format checks only.
- Send two URLs in one message, for example `https://example.org/info` and
  `https://bit.ly/bank/login/password/otp`. Bob can click the first. The
  second stays as text. Open the status beside Forward for the heuristic reason. The app does
  not visit either destination.
- In a signed-out profile, select **Link a device with QR** and create a
  request for `bob`. Open its URL in Bob's signed-in profile, explicitly
  approve, and watch the requesting profile sign in. Revoke that session in
  **Connected devices**. For a phone on the same network, use the reachable
  LAN origin in the [quick start](../README.md).

## Local F-Droid regression fixtures

Use the two original APKs from the regression report. The tests check each
file's SHA-256, archive member count, model inference, and receiver download
response. The portable test suite includes a separate resource-heavy APK case.

```powershell
$env:BANKSENTRY_FDROID_FIXTURES = (Resolve-Path ..).Path
.\.release-venv\Scripts\python.exe -m pytest -q
```

Set the environment variable to the directory that contains the two files if
they are stored elsewhere. The local APKs are excluded from the source archive.


## Browser picker regression

With Node.js 20 or newer and the Python requirements installed, run
```sh
npm ci
npx playwright-core install chromium
npm run test:browser
```

Use the Python from your virtual environment on PATH or set
`BANKSENTRY_PYTHON` to its executable. You can also set
`BANKSENTRY_BROWSER_EXECUTABLE` to an installed Chrome executable.
For the recording’s exact APKs, point `BANKSENTRY_SEND_FIXTURES` at a
directory containing `biz.binarysolutions.vatcalculator_11.apk` and
`com.marktka.calculatorYou_33.apk`. Without that variable, the browser
test uses the bundled Android fixture. The test runs a temporary Flask
instance and reports upload and scan timings separately.

The browser suite also creates three sample accounts, finds a peer by exact
username, and checks that the unrelated account cannot access the conversation,
download, or audit log.
