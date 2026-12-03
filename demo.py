"""Create harmless ZIPs and demonstrate the download boundary over local HTTP."""

import argparse
import json
import time
import uuid
import zipfile
from http.cookiejar import CookieJar
from io import BytesIO
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPCookieProcessor, Request, build_opener


def fixtures():
    for filename, member, payload in (
        ("allowed.zip", "readme.txt", b"BankSentry benign text fixture.\n"),
        ("blocked.zip", "policy-example.sh", b"Harmless demo text. The suffix triggers policy.\n"),
    ):
        buffer = BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(member, payload)
        yield filename, buffer.getvalue()


class BrowserSession:
    def __init__(self, base, username):
        self.base = base.rstrip("/")
        self.http = build_opener(HTTPCookieProcessor(CookieJar()))
        self.csrf = self.json("/api/session")["csrf_token"]
        payload = json.dumps({"username": username, "password": username + "-local-demo"}).encode()
        self.csrf = self.json("/api/auth/login", payload, "application/json")["csrf_token"]

    def request(self, route, data=None, content_type=None):
        headers = {"X-CSRF-Token": self.csrf} if data is not None else {}
        if content_type:
            headers["Content-Type"] = content_type
        request = Request(self.base + route, data, headers)
        try:
            with self.http.open(request, timeout=10) as response:
                return response.status, response.read()
        except HTTPError as error:
            with error:
                return error.code, error.read()

    def json(self, route, data=None, content_type=None):
        status, raw = self.request(route, data, content_type)
        if status != 200:
            raise RuntimeError(f"{route} returned HTTP {status}")
        return json.loads(raw)

    def send(self, filename, data):
        boundary = uuid.uuid4().hex
        body = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="chat_id"\r\n\r\nseed:alice:bob\r\n'
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f'Content-Type: application/zip\r\n\r\n'
        ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
        return self.json("/api/send", body, f"multipart/form-data; boundary={boundary}")["id"]


def verify(url):
    parsed = urlsplit(url)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
        raise ValueError("Use the local HTTP demo address")
    alice, bob = BrowserSession(url, "alice"), BrowserSession(url, "bob")
    for filename, data in fixtures():
        attachment_id = alice.send(filename, data)
        expected = "allowed" if filename == "allowed.zip" else "blocked"
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            messages = bob.json("/api/messages/seed:bob:alice")
            card = next(row["attachment"] for row in messages if row["id"] == attachment_id)
            if card["scan_status"] != "pending":
                break
            time.sleep(0.1)
        if card["scan_status"] != expected:
            raise RuntimeError(f"{filename} returned {card['scan_status']}, expected {expected}")
        status, body = bob.request(f"/api/download/{attachment_id}")
        if expected == "allowed" and (status != 200 or body != data):
            raise RuntimeError("Allowed response did not match the uploaded ZIP")
        if expected == "blocked" and (status != 403 or "unsupported_executable" not in json.loads(body)["reason_codes"]):
            raise RuntimeError("Blocked response did not contain the expected policy denial")
        events = bob.json(card["audit_url"])
        if [item["event"] for item in events[:2]] != ["download", "scan"]:
            raise RuntimeError("Expected both scan and download audit evidence")
        print(f"{filename} | HTTP {status} | attachment {attachment_id}")
        for entry in reversed(events[:2]):
            evidence = entry["evidence"]
            print(f"  {entry['event']} {entry['outcome']} | {evidence['reason_codes'][0]} | {entry['policy']}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--fixtures", type=Path, metavar="DIRECTORY")
    group.add_argument("--verify", metavar="LOCAL_URL")
    args = parser.parse_args()
    if args.fixtures:
        args.fixtures.mkdir(parents=True, exist_ok=True)
        for name, data in fixtures():
            with (args.fixtures / name).open("xb") as stream:
                stream.write(data)
    else:
        verify(args.verify)
