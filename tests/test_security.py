import hashlib
import os
import sqlite3
import threading
import time
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

import app as banksentry
import model_utils
from attachment_policy import ALLOWED, BLOCKED, PENDING, UNVERIFIED

ALICE_CHAT = "seed:alice:bob"
BOB_CHAT = "seed:bob:alice"


@pytest.fixture
def app(tmp_path, monkeypatch):
    config = banksentry.app.config
    monkeypatch.setitem(config, "TESTING", True)
    monkeypatch.setitem(config, "DATABASE", str(tmp_path / "test.db"))
    monkeypatch.setitem(config, "UPLOAD_FOLDER", str(tmp_path / "attachments"))
    banksentry.initialize_database()
    yield banksentry.app
    deadline = time.monotonic() + 30
    while banksentry.scan_jobs and time.monotonic() < deadline:
        time.sleep(0.01)
    assert not banksentry.scan_jobs


def post(client, url, **kwargs):
    csrf = client.get("/api/session").json["csrf_token"]
    return client.post(url, headers={"X-CSRF-Token": csrf}, **kwargs)


def sign_in(client, username):
    response = post(client, "/api/auth/login", json={
        "username": username, "password": f"{username}-local-demo",
    })
    assert response.status_code == 200
    return client


@pytest.fixture
def users(app):
    return sign_in(app.test_client(), "alice"), sign_in(app.test_client(), "bob")


def zip_bytes(members):
    output = BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return output.getvalue()


def upload(sender, data, filename="sample.zip", chat=ALICE_CHAT):
    response = post(sender, "/api/send", data={"chat_id": chat, "file": (BytesIO(data), filename)})
    assert response.status_code == 200
    return response.json["id"]


def await_verdict(receiver, attachment_id, chat=BOB_CHAT, decision=None):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        messages = receiver.get(f"/api/messages/{chat}")
        assert messages.status_code == 200
        card = next(item["attachment"] for item in messages.json if item["id"] == attachment_id)
        if card["scan_status"] == decision or (decision is None and card["scan_status"] != PENDING):
            return card
        time.sleep(0.02)
    pytest.fail(f"Expected verdict {decision}, got {card['scan']}")


def test_credentials_csrf_and_legacy_pairing_disabled(app):
    client = app.test_client()
    assert client.post("/api/auth/login", json={}).status_code == 403
    assert post(client, "/api/auth/login", json={"phone": "+12025550102", "token": "old"}).status_code == 401
    assert post(client, "/api/auth/login", json={"username": "bob", "password": "wrong"}).status_code == 401
    assert client.get("/api/auth/qr").status_code == 404
    assert client.get("/pair?token=old").status_code == 404
    assert not client.get("/api/session").json["authenticated"]


def test_sign_out_and_device_revocation_invalidate_replayed_cookies(app, users):
    alice, bob = users
    second = sign_in(app.test_client(), "alice")
    name = app.config["SESSION_COOKIE_NAME"]
    replay_second = app.test_client()
    replay_second.set_cookie(name, second.get_cookie(name).value)
    replay_alice = app.test_client()
    replay_alice.set_cookie(name, alice.get_cookie(name).value)
    devices = alice.get("/api/devices").json
    target = next(device["id"] for device in devices if not device["current"])
    bob_csrf = bob.get("/api/session").json["csrf_token"]
    assert bob.delete(f"/api/devices/{target}", headers={"X-CSRF-Token": bob_csrf}).status_code == 404
    alice_csrf = alice.get("/api/session").json["csrf_token"]
    assert alice.delete(f"/api/devices/{target}", headers={"X-CSRF-Token": alice_csrf}).status_code == 200
    assert second.get("/api/chats").status_code == 401
    assert replay_second.get("/api/chats").status_code == 401
    assert alice.get("/api/chats").status_code == bob.get("/api/chats").status_code == 200
    assert post(alice, "/api/auth/logout").status_code == 200
    assert replay_alice.get("/api/chats").status_code == 401
    assert bob.get("/api/chats").status_code == 200


def test_two_session_zip_download_and_audit(users, monkeypatch):
    alice, bob = users
    ready = threading.Event()
    inspect = banksentry.inspect_bytes

    def gated(data, kind):
        if not ready.wait(5):
            raise RuntimeError("Test failed to release worker")
        return inspect(data, kind)

    monkeypatch.setattr(banksentry, "inspect_bytes", gated)
    benign = zip_bytes({"readme.txt": b"BankSentry demo"})
    allowed = upload(alice, benign)
    blocked = upload(alice, zip_bytes({"policy-demo.sh": b"harmless fixture\n"}))
    allowed_url = f"/api/download/{allowed}"
    blocked_url = f"/api/download/{blocked}"
    try:
        assert bob.get(allowed_url).status_code == 425
        assert alice.get(allowed_url).status_code == 404
    finally:
        ready.set()

    allowed_card = await_verdict(bob, allowed)
    blocked_card = await_verdict(bob, blocked)
    assert allowed_card["scan_status"] == ALLOWED
    assert allowed_card["download_url"] == allowed_url
    response = bob.get(allowed_url)
    assert response.status_code == 200 and response.data == benign
    assert response.headers["Content-Disposition"].startswith("attachment;")
    assert response.headers["Cache-Control"] == "no-store"
    assert blocked_card["scan_status"] == BLOCKED and blocked_card["download_url"] is None
    assert bob.get(blocked_url).status_code == 403
    assert alice.get(blocked_url).status_code == 404
    events = bob.get(blocked_card["audit_url"]).json
    assert [(row["event"], row["outcome"]) for row in events] == [
        ("download", "denied"), ("scan", "blocked"),
    ]
    assert all(row["attachment_id"] == blocked and row["digest"] and row["policy"] and row["model"] for row in events)
    assert all(row["evidence"]["reason_codes"] == ["unsupported_executable"] for row in events)
    assert {row["outcome"] for row in bob.get(allowed_card["audit_url"]).json} == {"allowed", "denied"}


def test_exact_attachment_auth_and_legacy_path(app, users):
    alice, bob = users
    private = upload(alice, b"private local note", "notes.txt", "help-desk")
    mine = await_verdict(alice, private, "help-desk")
    assert alice.get(mine["download_url"]).data == b"private local note"
    assert bob.get(mine["download_url"]).status_code == 404
    assert bob.get(mine["audit_url"]).status_code == 404
    assert app.test_client().get(mine["download_url"]).status_code == 401
    assert alice.get(mine["download_url"] + "0").status_code == 404
    old_id = "legacy-attachment"
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        connection.execute(
            """INSERT INTO messages (id, chat_id, owner_id, sender_phone, type, body, attachment_json, created_at)
               VALUES (?, 'help-desk', 'banksentry:alice', '+12025550101', 'attachment', 'legacy.txt',
                       '{"stored_name":"legacy.txt","name":"legacy.txt","download_url":"/api/download/legacy.txt"}', '12:00')""",
            (old_id,),
        )
    assert alice.get("/api/download/legacy.txt").status_code == 404
    assert alice.get(f"/api/download/{old_id}").status_code == 404
    old = await_verdict(alice, old_id, "help-desk")
    assert old["scan_status"] == UNVERIFIED and old["download_url"] is None


def test_direct_message_nonparticipant(app, users):
    alice, bob = users
    third_phone = "+12025550103"
    contact = post(alice, "/api/contacts", json={"name": "Offline contact", "phone": third_phone})
    attachment_id = upload(alice, b"private attachment", "note.txt", contact.json["id"])
    assert bob.get(f"/api/download/{attachment_id}").status_code == 404
    assert bob.get(f"/api/attachments/{attachment_id}/audit").status_code == 404


def test_transient_failure_can_retry_without_being_cached(app, users, monkeypatch):
    alice, bob = users
    inspect = banksentry.inspect_bytes

    def fail(*_):
        raise RuntimeError("private text that must stay out of evidence")

    monkeypatch.setattr(banksentry, "inspect_bytes", fail)
    data = zip_bytes({"readme.txt": b"hello"})
    attachment_id = upload(alice, data)
    card = await_verdict(bob, attachment_id)
    assert card["scan_status"] == UNVERIFIED
    assert card["download_url"] is None
    denied = bob.get(f"/api/download/{attachment_id}")
    assert denied.status_code == 403 and denied.json["reason_codes"] == ["scanner_error"]
    assert b"private text" not in denied.data
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        assert connection.execute("SELECT COUNT(*) FROM verdict_cache").fetchone()[0] == 0

    monkeypatch.setattr(banksentry, "inspect_bytes", inspect)
    monkeypatch.setattr(banksentry, "RETRY_DELAY", 0)
    card = await_verdict(bob, attachment_id, decision=ALLOWED)
    assert bob.get(card["download_url"]).data == data


def test_cache_keys_policy_model_type_and_changed_bytes(users, monkeypatch):
    alice, bob = users
    data = zip_bytes({"readme.txt": b"hello"})
    first = upload(alice, data)
    assert not await_verdict(bob, first)["scan"]["cache_hit"]
    same = upload(alice, data)
    assert await_verdict(bob, same)["scan"]["cache_hit"]
    wrong_type = upload(alice, data, "sample.apk")
    assert await_verdict(bob, wrong_type)["scan"]["reason_codes"] == ["format_mismatch"]

    monkeypatch.setattr(banksentry, "POLICY_VERSION", "test-policy")
    assert bob.get(f"/api/download/{first}").status_code == 425
    assert not await_verdict(bob, first)["scan"]["cache_hit"]
    monkeypatch.setattr(banksentry, "model_version", lambda _: "test-model")
    assert bob.get(f"/api/download/{first}").status_code == 425
    assert not await_verdict(bob, first)["scan"]["cache_hit"]

    replacement = zip_bytes({"policy-demo.sh": b"harmless"})
    banksentry.attachment_path(first).write_bytes(replacement)
    assert bob.get(f"/api/download/{first}").status_code == 425
    assert await_verdict(bob, first)["scan_status"] == BLOCKED
    assert bob.get(f"/api/download/{first}").status_code == 403


def test_opt_in_expiry_cleans_bytes_but_keeps_decision(app, users, monkeypatch):
    monkeypatch.setitem(app.config, "ATTACHMENT_RETENTION_HOURS", 24)
    alice, bob = users
    attachment_id = upload(alice, zip_bytes({"readme.txt": b"hello"}))
    await_verdict(bob, attachment_id, decision=ALLOWED)
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        connection.execute("UPDATE attachments SET retention_until = 0 WHERE id = ?", (attachment_id,))
    denied = bob.get(f"/api/download/{attachment_id}")
    assert denied.status_code == 403 and denied.json["reason_codes"] == ["file_expired"]
    assert bob.get(f"/api/messages/{BOB_CHAT}").status_code == 200
    assert not banksentry.attachment_path(attachment_id).exists()
    events = bob.get(f"/api/attachments/{attachment_id}/audit").json
    assert {entry["event"] for entry in events} == {"scan", "download"}


def test_default_history_ignores_legacy_deadline_and_reopens_surviving_bytes(app, users):
    alice, bob = users
    data = zip_bytes({"readme.txt": b"history"})
    ordinary = upload(alice, data, "durable.zip")
    recovered = upload(alice, data, "recovered.zip")
    missing = upload(alice, data, "missing.zip")
    await_verdict(bob, recovered, decision=ALLOWED)
    primary, legacy = banksentry.attachment_storage_paths(recovered)
    primary.rename(legacy)
    banksentry.attachment_path(missing).unlink()
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        connection.execute("UPDATE attachments SET expires_at = 0")
        connection.execute("UPDATE attachments SET removed_at = 1 WHERE id IN (?, ?)", (recovered, missing))
        # Simulate the schema shipped before explicit retention existed.
        connection.execute("ALTER TABLE attachments DROP COLUMN retention_until")

    banksentry.initialize_database()
    assert legacy.is_file()
    pending = bob.get(f"/api/download/{recovered}")
    assert pending.status_code == 425
    await_verdict(bob, recovered, decision=ALLOWED)
    await_verdict(bob, ordinary, decision=ALLOWED)
    assert bob.get(f"/api/download/{ordinary}").data == data
    assert bob.get(f"/api/download/{recovered}").data == data
    assert alice.get(f"/api/download/{recovered}").status_code == 404
    unavailable = bob.get(f"/api/download/{missing}")
    assert unavailable.status_code == 403
    assert unavailable.json["explanation"] == "Attachment unavailable. Ask the sender to resend."
    events = bob.get(f"/api/attachments/{recovered}/audit").json
    assert sum(event["event"] == "scan" for event in events) == 2


@pytest.mark.parametrize(("data", "kind", "decision", "code"), [
    (zip_bytes({"readme.txt": b"hello"}), "zip", ALLOWED, "zip_inspected"),
    (zip_bytes({"../readme.txt": b"hello"}), "zip", BLOCKED, "unsafe_archive_path"),
    (zip_bytes({"nested.txt": zip_bytes({"a.txt": b"hello"})}), "zip", UNVERIFIED, "unsupported_member"),
    (zip_bytes({"note.txt": b"#! test fixture"}), "zip", BLOCKED, "unsupported_executable"),
    (zip_bytes({"AndroidManifest.xml": b"not a compiled Android manifest"}), "apk", UNVERIFIED, "apk_primary_dex_missing"),
    (zip_bytes({"AndroidManifest.xml": b"invalid", "classes.dex": b"invalid"}), "apk", UNVERIFIED, "malformed_apk"),
    (zip_bytes({"AndroidManifest.xml": b"invalid"}), "zip", UNVERIFIED, "format_mismatch"),
    (zip_bytes({f"nested-{i}.apk": b"apk" for i in range(6)}), "zip", UNVERIFIED, "embedded_apk_limit"),
    (zip_bytes({"note.txt": b"hello"}), "text", UNVERIFIED, "format_mismatch"),
])
def test_static_policy(data, kind, decision, code):
    result = model_utils.inspect_bytes(data, kind)
    assert result["decision"] == decision and result["reason_codes"] == [code]


@pytest.mark.parametrize("candidate", [
    "javascript:alert(1)", "https://[bad", "https://example.org:oops", "https://example.org:99999",
    "https://user@example.org", "https://example.org\\@other.example", "https://ex\tample.org",
    "https://example.org:", "https://example.org\N{FULLWIDTH FULL STOP}test",
    "https://0x7f000001/", "https://127.1/", "https://example.org/%xx",
])
def test_malformed_urls_are_nonclickable(candidate):
    result = model_utils.analyze_link(candidate)
    assert result["decision"] == UNVERIFIED and result["url"] is None


def test_links_use_the_validated_url_for_display(users):
    alice, bob = users
    candidates = ["HTTPS://example.org/info", "https://bit.ly/bank/login/password/otp", "javascript:alert(1)"]
    for link in candidates:
        assert post(alice, "/api/send", data={"chat_id": ALICE_CHAT, "link": link}).status_code == 200
    messages = bob.get(f"/api/messages/{BOB_CHAT}").json
    cards = [message["attachment"] for message in messages]
    assert [card["scan_status"] for card in cards] == [ALLOWED, BLOCKED, UNVERIFIED]
    assert cards[0]["download_url"] == cards[0]["scan"]["url"] == "https://example.org/info"
    assert all(card["download_url"] is None for card in cards[1:])


def test_live_apk_inference(users):
    alice, bob = users
    fixture = Path(__file__).parent / "fixtures" / "androguard-TestActivity.apk"
    data = fixture.read_bytes()
    assert hashlib.sha256(data).hexdigest() == "3bb32dd50129690bce850124ea120aa334e708eaa7987cf2329fd1ea0467a0eb"
    attachment_id = upload(alice, data, "TestActivity.apk")
    card = await_verdict(bob, attachment_id)
    scan = card["scan"]
    assert scan["detected_type"] == "apk", scan
    assert scan["inspected_dex"] >= 1 and scan["matched_features"] > 0
    assert scan["model_version"].startswith("sha256:")
    assert 0 <= scan["model_score"] <= 1
    assert scan["model_score"] == pytest.approx(0.0666475926)
    assert scan["model_threshold"] == 0.60 and scan["decision"] == ALLOWED
    response = bob.get(f"/api/download/{attachment_id}")
    assert response.status_code == 200 and response.data == data


def test_storage_limit_rolls_back_message_and_keeps_private_files(app, users, monkeypatch):
    alice, _ = users
    monkeypatch.setattr(banksentry, "MAX_ATTACHMENTS", 1)
    first = upload(alice, b"hello", "readme.txt")
    rejected = post(alice, "/api/send", data={
        "chat_id": ALICE_CHAT, "file": (BytesIO(b"second"), "second.txt"),
    })
    assert rejected.status_code == 503
    directory = Path(app.config["UPLOAD_FOLDER"])
    assert list(directory.iterdir()) == [banksentry.attachment_path(first)]
    orphan = banksentry.attachment_path("f" * 32)
    orphan.write_bytes(b"interrupted upload")
    private = directory / ("a" * 32 + ".bin")
    private.write_bytes(b"private")
    banksentry.initialize_database()
    assert not orphan.exists()
    assert private.read_bytes() == b"private"
    assert banksentry.attachment_path(first).read_bytes() == b"hello"
    assert len(alice.get(f"/api/messages/{ALICE_CHAT}").json) == 1


def test_zip_inspects_benign_embedded_apk():
    fixture = Path(__file__).parent / "fixtures" / "androguard-TestActivity.apk"
    result = model_utils.inspect_bytes(
        zip_bytes({"hello.txt": b"hello", "sample.apk": fixture.read_bytes()}), "zip"
    )
    assert result["decision"] == ALLOWED and result["embedded_apk_count"] == 1
    assert result["embedded_results"][0]["reason_codes"] == ["apk_below_threshold"]


def test_receiver_only_inspection_survives_repeated_polls(users, monkeypatch):
    alice, bob = users
    started = threading.Event()
    release = threading.Event()
    calls = []
    inspect = banksentry.inspect_bytes

    def gated(data, kind):
        calls.append(kind)
        started.set()
        assert release.wait(15)
        return inspect(data, kind)

    monkeypatch.setattr(banksentry, "inspect_bytes", gated)
    attachment_id = upload(alice, zip_bytes({"readme.txt": b"safe"}), "receiver-only.zip")
    audit_url = f"/api/attachments/{attachment_id}/audit"
    download_url = f"/api/download/{attachment_id}"

    def assert_sender_view():
        messages = alice.get(f"/api/messages/{ALICE_CHAT}").json
        message = next(row for row in messages if row["id"] == attachment_id)
        assert message["attachment"] == {"kind": "file", "name": "receiver-only.zip", "status": "sent"}
        assert "blocked" not in message
        assert alice.get(audit_url).status_code == 404
        assert alice.get(download_url).status_code == 404

    assert_sender_view()
    assert_sender_view()
    assert not started.is_set() and not banksentry.scan_jobs
    try:
        assert await_verdict(bob, attachment_id, decision=PENDING)["download_url"] is None
        assert started.wait(5)
        for _ in range(5):
            assert_sender_view()
            assert await_verdict(bob, attachment_id, decision=PENDING)["download_url"] is None
        assert calls == ["zip"]
    finally:
        release.set()
    assert await_verdict(bob, attachment_id, decision=ALLOWED)["download_url"] == download_url
    assert_sender_view()

    # Simulate a request that read before completion and reaches scheduling afterward.
    deadline = time.monotonic() + 5
    while attachment_id in banksentry.scan_jobs and time.monotonic() < deadline:
        time.sleep(0.01)
    assert attachment_id not in banksentry.scan_jobs
    lookup = banksentry.stored_scan
    stale = True

    def stale_once(*args):
        nonlocal stale
        if stale:
            stale = False
            return None, None
        return lookup(*args)

    monkeypatch.setattr(banksentry, "stored_scan", stale_once)
    bob.get(f"/api/messages/{BOB_CHAT}")
    assert await_verdict(bob, attachment_id, decision=ALLOWED)
    assert not banksentry.scan_jobs and calls == ["zip"]
    assert [row["event"] for row in bob.get(audit_url).json] == ["scan"]


def test_unprefixed_attachment_rechecked_and_missing_is_explicit(users):
    alice, bob = users
    data = zip_bytes({"readme.txt": b"old layout"})
    attachment_id = upload(alice, data, "allowed.zip")
    primary, old = banksentry.attachment_storage_paths(attachment_id)
    primary.rename(old)
    card = await_verdict(bob, attachment_id, decision=ALLOWED)
    assert bob.get(card["download_url"]).data == data
    assert not primary.exists() and old.read_bytes() == data
    old.unlink()
    card = await_verdict(bob, attachment_id, decision=UNVERIFIED)
    assert card["scan"]["availability"] == "unavailable"
    assert card["scan"]["reason_codes"] == ["file_unavailable"]
    assert card["download_url"] is None
    response = bob.get(f"/api/download/{attachment_id}")
    assert response.status_code == 403 and response.json["availability"] == "unavailable"
    assert bob.get(card["audit_url"]).json[0]["evidence"]["reason_codes"] == ["file_unavailable"]


def test_apk_resource_layout_keeps_zip_limits_and_requires_real_inference():
    fixture = Path(__file__).parent / "fixtures" / "androguard-TestActivity.apk"
    output = BytesIO()
    with zipfile.ZipFile(fixture) as original, zipfile.ZipFile(output, "w") as expanded:
        for entry in original.infolist():
            expanded.writestr(entry, original.read(entry))
        for index in range(250):
            expanded.writestr(f"res/{index}.txt", b"fixture resource")
        expanded.writestr("res/Resource.txt", b"uppercase")
        expanded.writestr("res/resource.txt", b"lowercase")
    data = output.getvalue()
    apk_result = model_utils.inspect_bytes(data, "apk")
    assert apk_result["decision"] == ALLOWED
    assert apk_result["inspected_dex"] == 1 and apk_result["model_score"] < apk_result["model_threshold"]
    assert model_utils.inspect_bytes(data, "zip")["reason_codes"] == ["archive_entry_limit"]
    collision = zip_bytes({"Readme.txt": b"one", "readme.txt": b"two"})
    assert model_utils.inspect_bytes(collision, "zip")["reason_codes"] == ["duplicate_archive_entry"]


def test_apk_preflight_reports_which_limit_fired(monkeypatch):
    data = zip_bytes({"AndroidManifest.xml": b"fake", "classes.dex": b"fake"})
    monkeypatch.setattr(model_utils, "MAX_APK_MEMBERS", 1)
    result = model_utils.inspect_bytes(data, "apk")
    assert result["reason_codes"] == ["archive_entry_limit"]
    assert result["explanation"] == "APK has 2 entries. The limit is 1."
    monkeypatch.setattr(model_utils, "MAX_APK_MEMBERS", 2)
    monkeypatch.setattr(model_utils, "MAX_APK_DIRECTORY_BYTES", 1)
    assert model_utils.inspect_bytes(data, "apk")["reason_codes"] == ["archive_directory_size_limit"]


@pytest.mark.parametrize(("filename", "digest", "entries"), [
    ("biz.binarysolutions.vatcalculator_11.apk",
     "bec3b8076c0f14a36443fdb7b8b2c30588da181f44c1491ac7ed9d271f707147", 951),
    ("com.github.characterdog.bmicalculator_3.apk",
     "f030788fe2a88cd89cc0658b85d4c52c3fadccf83ea0425a57dce9b212fda400", 640),
])
def test_exact_local_fdroid_apk_download(users, filename, digest, entries):
    fixture_root = os.environ.get("BANKSENTRY_FDROID_FIXTURES")
    if not fixture_root:
        pytest.skip("Set BANKSENTRY_FDROID_FIXTURES to the directory containing the two local APKs")
    data = (Path(fixture_root) / filename).read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest
    with zipfile.ZipFile(BytesIO(data)) as apk:
        assert len(apk.infolist()) == entries
    alice, bob = users
    attachment_id = upload(alice, data, filename)
    card = await_verdict(bob, attachment_id)
    scan = card["scan"]
    assert scan["detected_type"] == "apk" and scan["inspected_dex"] == 1
    assert scan["model_threshold"] == 0.60
    assert scan["decision"] == ALLOWED and scan["model_score"] < scan["model_threshold"]
    response = bob.get(f"/api/download/{attachment_id}")
    assert response.status_code == 200 and response.data == data
    print(f"{filename}: APK inference score {scan['model_score']}, decision allowed, download HTTP 200")


def test_chat_list_is_ordered_by_latest_message_without_exposing_scan_data(users, monkeypatch):
    alice, _ = users
    def unexpected_scan(*args):
        pytest.fail("Chat-list previews must not inspect attachment bytes")

    monkeypatch.setattr(banksentry, "inspect_bytes", unexpected_scan)
    assert post(alice, "/api/send", data={"chat_id": "help-desk", "body": "First note"}).status_code == 200
    upload(alice, zip_bytes({"readme.txt": b"safe"}), "newest.zip")
    chats = alice.get("/api/chats").json
    assert [chat["id"] for chat in chats[:2]] == [ALICE_CHAT, "help-desk"]
    newest = chats[0]["last_message"]
    assert newest["body"] == "newest.zip"
    assert newest["attachment"] is None and "activity_order" not in newest
    assert not banksentry.scan_jobs


def test_attachment_retry_reuses_persisted_ack_without_scanning(app, users, monkeypatch):
    alice, _ = users

    def unexpected_scan(*_):
        pytest.fail("Upload acknowledgments must be independent of inspection")

    monkeypatch.setattr(banksentry, "inspect_bytes", unexpected_scan)

    def send(content):
        return post(alice, "/api/send", data={
            "chat_id": ALICE_CHAT, "upload_token": "5" * 32,
            "file": (BytesIO(content), "retry.txt"),
        })

    first = send(b"original")
    retry = send(b"original")
    assert first.status_code == retry.status_code == 200
    assert retry.json == first.json
    assert send(b"changed!").status_code == 409
    messages = alice.get(f"/api/messages/{ALICE_CHAT}").json
    assert [message["id"] for message in messages] == [first.json["id"]]
    assert messages[0]["attachment"] == {"kind": "file", "name": "retry.txt", "status": "sent"}
    assert banksentry.attachment_path(first.json["id"]).read_bytes() == b"original"
    with sqlite3.connect(app.config["DATABASE"]) as connection:
        assert connection.execute("SELECT COUNT(*) FROM attachments").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM attachment_scans").fetchone()[0] == 0



def register(client, name, username, password="valid fictional passphrase"):
    return post(client, "/api/auth/register", json={
        "name": name, "username": username, "password": password,
    })


def register_and_login(client, username, name=None):
    assert register(client, name or username, username).status_code == 201
    return post(client, "/api/auth/login", json={
        "username": username.upper(), "password": "valid fictional passphrase",
    })


def test_registration_requires_csrf_validates_and_hashes(app):
    client = app.test_client()
    assert client.post("/api/auth/register", json={}).status_code == 403
    assert register(client, "", "validuser").status_code == 400
    assert register(client, "Valid Name", "bad user").status_code == 400
    assert register(client, "Valid Name", "validuser", "short").status_code == 400
    assert register(client, "New User", "NewUser").status_code == 201
    assert not client.get("/api/session").json["authenticated"]
    wrong = post(client, "/api/auth/login", json={"username": "NewUser", "password": "wrong"})
    assert wrong.status_code == 401
    login = post(client, "/api/auth/login", json={
        "username": "NEWUSER", "password": "valid fictional passphrase",
    })
    assert login.status_code == 200 and login.json["user"]["username"] == "newuser"
    assert "password_hash" not in login.json["user"]
    assert client.get("/api/chats").json == []
    with banksentry.get_db() as db:
        saved = db.execute("SELECT password_hash FROM account_credentials WHERE username = ?", ("newuser",)).fetchone()[0]
    assert saved != "valid fictional passphrase"
    assert banksentry.check_password_hash(saved, "valid fictional passphrase")


def test_username_uniqueness_is_case_insensitive(app):
    first, second = app.test_client(), app.test_client()
    assert register(first, "First", "Mixed.Name").status_code == 201
    assert register(second, "Second", "MIXED.NAME").status_code == 409
    assert register(second, "Second", "ALICE").status_code == 409
    with banksentry.get_db() as db:
        row = db.execute("SELECT user_id, password_hash FROM account_credentials").fetchone()
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 3
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE account_credentials SET username = NULL WHERE user_id = ?", (row["user_id"],))
        db.execute("INSERT INTO users VALUES ('test-id','Other','opaque-other','O')")
        with pytest.raises(sqlite3.IntegrityError, match="account_credentials.username"):
            db.execute("INSERT INTO account_credentials VALUES ('test-id','MIXED.NAME',?)", (row["password_hash"],))
        with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
            db.execute("INSERT INTO account_credentials VALUES ('test-id','ALICE',?)", (row["password_hash"],))


def test_registered_conversation_isolation(app):
    first, receiver, stranger = [app.test_client() for _ in range(3)]
    for client, username in zip((first, receiver, stranger), ("member-one", "member-two", "member-three")):
        assert register_and_login(client, username).status_code == 200
        assert client.get("/api/chats").json == []
    assert post(first, "/api/conversations", json={"username": "member"}).status_code == 404
    own_chat = post(first, "/api/conversations", json={"username": "MEMBER-TWO"}).json["id"]
    assert post(first, "/api/conversations", json={"username": "member-two"}).json["id"] == own_chat
    assert post(first, "/api/send", data={"chat_id": own_chat, "body": "Private text"}).status_code == 200
    attachment_id = upload(first, zip_bytes({"readme.txt": b"Test ZIP"}), "account.zip", own_chat)
    receiver_chat = receiver.get("/api/chats").json[0]["id"]
    card = await_verdict(receiver, attachment_id, receiver_chat)
    assert card["scan_status"] == ALLOWED
    assert receiver.get(card["download_url"]).status_code == 200
    assert receiver.get(card["audit_url"]).status_code == 200
    sender_attachment = first.get(f"/api/messages/{own_chat}").json[-1]["attachment"]
    assert sender_attachment == {"kind": "file", "name": "account.zip", "status": "sent"}
    assert stranger.get("/api/chats").json == []
    assert stranger.get(f"/api/messages/{own_chat}").status_code == 404
    assert stranger.get(f"/api/messages/{receiver_chat}").status_code == 404
    for client in (first, stranger):
        assert client.get(card["download_url"]).status_code == 404
        assert client.get(card["audit_url"]).status_code == 404


def test_startup_adds_registration_table_and_preserves_existing_conversation(app, users):
    alice, bob = users
    assert post(alice, "/api/send", data={"chat_id": ALICE_CHAT, "body": "Existing conversation"}).status_code == 200
    with banksentry.get_db() as db:
        db.execute("DROP TABLE account_credentials")
    banksentry.initialize_database()
    assert bob.get(f"/api/messages/{BOB_CHAT}").json[0]["body"] == "Existing conversation"
    assert register(app.test_client(), "After Migration", "after-migration").status_code == 201



def test_deployment_rejects_public_demo_password(monkeypatch):
    monkeypatch.setitem(banksentry.app.config, "DEMO_MODE", False)
    monkeypatch.setenv("BANKSENTRY_ALICE_PASSWORD", "alice-local-demo")
    monkeypatch.setenv("BANKSENTRY_BOB_PASSWORD", "strong deployment test password")
    with pytest.raises(RuntimeError, match="non-demo passwords"):
        banksentry.credentials()

def test_advertised_bob_credentials(app):
    client = app.test_client()
    assert b"<code>bob</code> / <code>bob-local-demo</code>" in client.get("/").data
    assert post(client, "/api/auth/login", json={
        "username": "BOB", "password": "bob-local-demo",
    }).json["user"]["username"] == "bob"


def test_qr_requires_intended_approval_browser_binding_and_single_use(app, users, monkeypatch):
    alice, bob = users
    requester = app.test_client()
    stranger = app.test_client()
    assert requester.post("/api/device-links", json={"username": "bob"}).status_code == 403
    monkeypatch.setenv("BANKSENTRY_PAIRING_ORIGIN", "http://192.168.0.10:5000")
    response = post(requester, "/api/device-links", json={"username": "BOB"})
    assert response.status_code == 201
    token = response.json["token"]
    link = f"/api/device-links/{token}"
    assert response.json["url"] == f"http://192.168.0.10:5000/link/{token}"
    assert requester.get(f"/link/{token}").headers["Referrer-Policy"] == "no-referrer"
    assert post(requester, link + "/claim").status_code == 202
    assert post(stranger, link + "/approve").status_code == 401
    assert post(alice, link + "/approve").status_code == 409
    assert post(bob, link + "/approve").status_code == 200
    assert post(bob, link + "/approve").status_code == 409
    assert post(stranger, link + "/claim").status_code == 404
    assert post(requester, link + "/claim").json["user"]["username"] == "bob"
    assert post(requester, link + "/claim").status_code == 404
    linked = next(device for device in bob.get("/api/devices").json if not device["current"])
    csrf = bob.get("/api/session").json["csrf_token"]
    assert bob.delete("/api/devices/" + linked["id"], headers={"X-CSRF-Token": csrf}).status_code == 200
    assert requester.get("/api/chats").status_code == 401
    assert bob.get("/api/chats").status_code == 200


@pytest.mark.parametrize("approved", [True, False])
def test_qr_expires_even_after_approval(app, users, approved):
    _, bob = users
    requester = app.test_client()
    registration = post(requester, "/api/device-links", json={"username": "bob"}).json
    token = registration["token"]
    link = f"/api/device-links/{token}"
    if approved:
        assert post(bob, link + "/approve").status_code == 200
    with banksentry.get_db() as connection:
        connection.execute("UPDATE device_links SET expires_at = 0 WHERE token = ?", (token,))
    assert post(bob, link + "/approve").status_code == 409
    assert post(requester, link + "/claim").status_code == 404
    assert not requester.get("/api/session").json["authenticated"]


@pytest.mark.parametrize("name", ["picture.png", "notes.txt", "paper.pdf", "office.docx"])
def test_renamed_apk_or_zip_is_rejected_before_persistence(users, name):
    alice, _ = users
    apk = (Path(__file__).parent / "fixtures" / "androguard-TestActivity.apk").read_bytes()
    archive = zip_bytes({"ordinary.txt": "Harmless text"})
    for data in [apk, archive]:
        response = post(alice, "/api/send", data={"chat_id": ALICE_CHAT, "file": (BytesIO(data), name)})
        assert response.status_code == 422
    assert not any(message["body"] == name for message in alice.get(f"/api/messages/{ALICE_CHAT}").json)


def test_ordinary_download_uses_type_and_never_previews_documents(users):
    from PIL import Image

    alice, bob = users
    image = BytesIO()
    Image.new("RGB", (16, 24), "blue").save(image, "PNG")
    png_id = upload(alice, image.getvalue(), "picture.png")
    text_id = upload(alice, b"Harmless text", "note.txt")
    for attachment_id, mime, inline in [(png_id, "image/png", True), (text_id, "text/plain", False)]:
        card = await_verdict(bob, attachment_id, decision=ALLOWED)
        assert card["scan"]["ordinary"]
        assert card["scan"]["limitation"] == "No malware scan performed."
        url = f"/api/download/{attachment_id}?preview=1"
        assert alice.get(url).status_code == 404
        response = bob.get(url)
        assert response.status_code == 200
        assert response.mimetype == mime
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Content-Disposition"].startswith("inline" if inline else "attachment")


def test_message_text_classifies_each_url(users):
    alice, bob = users
    body = "See https://example.org/info, avoid https://bit.ly/bank/login/password/otp and https://127.1/."
    sent = post(alice, "/api/send", data={"chat_id": ALICE_CHAT, "body": body})
    assert sent.status_code == 200
    alice_message = alice.get(f"/api/messages/{ALICE_CHAT}").json[-1]
    bob_message = bob.get(f"/api/messages/{BOB_CHAT}").json[-1]
    assert alice_message["attachment"] == {"kind": "link", "status": "sent"}
    parts = bob_message["attachment"]["parts"]
    assert "".join(part["text"] for part in parts) == body
    assert [part["scan"]["decision"] for part in parts if "scan" in part] == [ALLOWED, BLOCKED, UNVERIFIED]



def message_action(client, message_id, action, **fields):
    return post(client, f"/api/message-actions/{message_id}", json={"action": action, **fields})


def test_private_saved_replies_reactions_and_soft_deletion(app, users):
    alice, bob = users
    stranger = app.test_client()
    assert register_and_login(stranger, "stranger").status_code == 200
    sent_id = post(alice, "/api/send", data={"chat_id": ALICE_CHAT, "body": "Fresh rendezvous"}).json["id"]
    assert message_action(bob, sent_id, "save", saved=True).status_code == 200
    assert alice.get("/api/saved").json == []
    assert bob.get("/api/saved?q=RENDEZVOUS").json[0]["id"] == sent_id
    assert bob.get("/api/saved?q=missing").json == []
    assert stranger.get("/api/saved").json == []
    assert message_action(stranger, sent_id, "save", saved=True).status_code == 404
    assert message_action(stranger, sent_id, "react", reaction="👍").status_code == 404
    assert message_action(bob, sent_id, "react", reaction="👍").status_code == 200
    assert alice.get(f"/api/messages/{ALICE_CHAT}").json[-1]["peer_reaction"] == "👍"
    data = {"chat_id": BOB_CHAT, "body": "On my way", "reply_to": sent_id}
    answer = post(bob, "/api/send", data=data)
    assert answer.status_code == 200
    assert alice.get(f"/api/messages/{ALICE_CHAT}").json[-1]["reply_body"] == "Fresh rendezvous"
    assert post(bob, "/api/send", data={**data, "chat_id": "help-desk"}).status_code == 404
    assert post(bob, "/api/message-actions/delete", json={"ids": [sent_id, "invalid"]}).status_code == 404
    assert bob.get("/api/saved").json[0]["id"] == sent_id
    assert post(bob, "/api/message-actions/delete", json={"ids": [sent_id]}).status_code == 200
    assert bob.get("/api/saved").json == []
    assert [row["id"] for row in bob.get(f"/api/messages/{BOB_CHAT}").json] == [answer.json["id"]]
    assert bob.get(f"/api/messages/{BOB_CHAT}").json[-1]["reply_body"] is None
    assert [row["id"] for row in alice.get(f"/api/messages/{ALICE_CHAT}").json] == [sent_id, answer.json["id"]]
    assert message_action(bob, sent_id, "save", saved=True).status_code == 404


def test_forward_requires_recipient_verdict_and_independent_copy(users):
    alice, bob = users
    data = zip_bytes({"report.txt": "Harmless attachment"})
    source = upload(alice, data)
    assert message_action(alice, source, "forward", chat_id=ALICE_CHAT).status_code == 404
    assert message_action(bob, source, "forward", chat_id=BOB_CHAT).status_code == 409
    await_verdict(bob, source, decision=ALLOWED)
    forwarded = message_action(bob, source, "forward", chat_id=BOB_CHAT)
    assert forwarded.status_code == 201
    new_id = forwarded.json["id"]
    assert new_id != source
    assert bob.get(f"/api/download/{new_id}").status_code == 404
    assert alice.get(f"/api/download/{new_id}").status_code == 425
    await_verdict(alice, new_id, chat=ALICE_CHAT, decision=ALLOWED)
    assert alice.get(f"/api/download/{new_id}").data == data
    assert post(bob, "/api/message-actions/delete", json={"ids": [source]}).status_code == 200
    assert bob.get(f"/api/download/{source}").status_code == 404
    with banksentry.get_db() as connection:
        assert connection.execute("SELECT COUNT(*) FROM attachment_audit WHERE attachment_id = ?", (source,)).fetchone()[0]
    assert alice.get(f"/api/download/{new_id}").data == data
    for name, files, decision in [
        ("blocked.zip", {"fixture.sh": "only text"}, BLOCKED),
        ("unverified.zip", {"fixture.pdf": "only text"}, UNVERIFIED),
    ]:
        bad_id = upload(alice, zip_bytes(files), name)
        await_verdict(bob, bad_id, decision=decision)
        assert message_action(bob, bad_id, "forward", chat_id=BOB_CHAT).status_code == 409


def test_forwarded_url_is_checked_for_new_receiver_only(users):
    alice, bob = users
    body = "Avoid https://bit.ly/bank/login/password/otp"
    message = post(alice, "/api/send", data={"chat_id": ALICE_CHAT, "body": body}).json
    forwarded = message_action(bob, message["id"], "forward", chat_id=BOB_CHAT)
    assert forwarded.status_code == 201
    assert bob.get(f"/api/messages/{BOB_CHAT}").json[-1]["attachment"] == {"kind": "link", "status": "sent"}
    incoming = alice.get(f"/api/messages/{ALICE_CHAT}").json[-1]
    assert incoming["id"] != message["id"] and incoming["body"] == body
    assert incoming["attachment"]["scan_status"] == BLOCKED
    assert incoming["attachment"]["download_url"] is None


def test_configured_gif_catalog_search_download_and_auth(app, users, tmp_path, monkeypatch):
    import json
    alice, _ = users
    gif = (Path(app.static_folder) / "gifs" / "wave.gif").read_bytes()
    entries = []
    for index in range(6):
        name = f"demo-{index}.gif"
        (tmp_path / name).write_bytes(gif)
        entries.append(dict(file=name, name=f"Demo {index}", keywords="greeting wave", attribution="BankSentry CC0"))
    entries.append(dict(file="../forbidden.gif", name="Bad", keywords="greeting", attribution="invalid"))
    manifest = tmp_path / "catalog.json"
    manifest.write_text(json.dumps(entries), encoding="utf-8")
    monkeypatch.setitem(app.config, "GIF_CATALOG", str(manifest))
    assert app.test_client().get("/api/gifs").status_code == 401
    page = alice.get("/api/gifs?q=GREETING").json
    assert page["configured"] and len(page["items"]) == 4 and page["next_offset"] == 4
    rest = alice.get("/api/gifs?q=greeting&offset=4").json
    assert len(rest["items"]) == 2 and rest["next_offset"] is None
    assert alice.get("/api/gifs?q=missing").json["items"] == []
    assert alice.get("/api/gifs/forbidden.gif").status_code == 404
    assert app.test_client().get(page["items"][0]["url"]).status_code == 401
    response = alice.get(page["items"][0]["url"])
    assert response.mimetype == "image/gif" and response.data == gif


def test_old_text_only_url_becomes_checked_without_leaking_to_sender(users):
    alice, bob = users
    message_id = "e" * 32
    sender, receiver = (banksentry.DEMO_USERS[index][2] for index in (0, 1))
    body = "Old link https://example.org/info"
    with banksentry.get_db() as db:
        banksentry.create_message(db, (message_id, "dm:legacy", sender, receiver, "banksentry:alice"), "text", body)
    incoming = bob.get(f"/api/messages/{BOB_CHAT}").json[-1]
    outgoing = alice.get(f"/api/messages/{ALICE_CHAT}").json[-1]
    assert incoming["id"] == message_id and incoming["type"] == "link"
    assert incoming["attachment"]["parts"][-1]["scan"]["decision"] == ALLOWED
    assert outgoing["attachment"] == {"kind": "link", "status": "sent"}


def test_login_csrf_rejects_missing_and_invalid_tokens_and_keeps_origins_separate(app):
    client = app.test_client()
    one = "http://127.0.0.1:5000"
    two = "http://127.0.0.1:5001"
    first = client.get("/api/session", base_url=one)
    second = client.get("/api/session", base_url=two)
    assert first.headers["Set-Cookie"].split("=", 1)[0] == "banksentry_session_5000"
    assert second.headers["Set-Cookie"].split("=", 1)[0] == "banksentry_session_5001"
    for origin, other in ((one, two), (two, one)):
        missing = client.post("/api/auth/login", base_url=origin, headers={"Origin": origin}, json={})
        assert missing.status_code == 403 and missing.json.get("code") is None
        invalid = client.post("/api/auth/login", base_url=origin, headers={"Origin": origin, "X-CSRF-Token": "invalid"}, json={})
        assert invalid.status_code == 403 and invalid.json["code"] == "stale_csrf"
        cross = client.post("/api/auth/login", base_url=origin, headers={"Origin": other, "X-CSRF-Token": "invalid"}, json={})
        assert cross.status_code == 403 and cross.json.get("code") is None
    for origin, token in ((one, first.json["csrf_token"]), (two, second.json["csrf_token"])):
        denied = client.post("/api/auth/login", base_url=origin, headers={"Origin": origin, "X-CSRF-Token": token}, json={})
        assert denied.status_code == 401


def test_klipy_routes_private_credentials_and_rejects_non_provider_media(app, users, monkeypatch):
    from urllib.parse import parse_qs, urlsplit

    alice, _ = users
    monkeypatch.setitem(app.config, "KLIPY_APP_KEY", "fixture-key")
    urls = []
    good = "https://static.klipy.com/ii/example/approved.gif"
    def catalog(url):
        url = urlsplit(url)
        urls.append(url)
        return {"result": True, "data": {"has_next": True, "data": [
            {"slug": "good", "title": "Wave", "file": {"md": {"gif": {"url": good}}}},
            {"slug": "redirected", "file": {"md": {"gif": {"url": "https://static.klipy.com.example/other.gif"}}}},
        ]}}
    monkeypatch.setattr(banksentry.gif_provider, "read_catalog", catalog)
    trending = alice.get("/api/gifs")
    assert trending.status_code == 200 and trending.json["source"] == "klipy"
    assert b"fixture-key" not in trending.data
    assert len(trending.json["items"]) == 1 and trending.json["items"][0]["url"] == good
    assert trending.json["next_offset"] == 4
    alice.get("/api/gifs?q=hello+wave&offset=4")
    assert [url.path.rsplit("/", 1)[-1] for url in urls] == ["trending", "search"]
    assert parse_qs(urls[1].query)["q"] == ["hello wave"]
    assert parse_qs(urls[1].query)["page"] == ["2"]
    assert app.test_client().get("/api/gifs").status_code == 401
    monkeypatch.setattr(banksentry.gif_provider, "read_catalog", lambda _: {"result": False})
    assert alice.get("/api/gifs").status_code == 503


def test_parallel_auth_proofs_survive_rotation_and_reject_cross_origin_use(app):
    client = app.test_client()
    origin = "http://127.0.0.1:5000"
    passive = client.get("/api/session?passive=1", base_url=origin)
    assert passive.json["csrf_token"] is None and "Set-Cookie" not in passive.headers
    tokens = [client.get("/api/auth/form-token", base_url=origin) for _ in range(2)]
    names = {response.headers["Set-Cookie"].split("=", 1)[0] for response in tokens}
    assert len(names) == 2 and all(name.startswith("banksentry_session_5000_form_") for name in names)
    login_headers = {"Origin": origin, "X-Auth-CSRF-Token": tokens[1].json["form_token"]}
    login = client.post("/api/auth/login", base_url=origin, headers=login_headers,
                        json={"username": "bob", "password": "bob-local-demo"})
    assert login.status_code == 200
    assert client.post("/api/auth/logout", base_url=origin,
                       headers={"X-CSRF-Token": login.json["csrf_token"]}).status_code == 200
    data = {"name": "Demo Account", "username": "proof-test", "password": "fictional passphrase"}
    proof = {"Origin": origin, "X-Auth-CSRF-Token": tokens[0].json["form_token"]}
    cross = client.post("/api/auth/register", base_url=origin,
                        headers={**proof, "Origin": "http://127.0.0.1:5001"}, json=data)
    assert cross.status_code == 403 and "code" not in cross.json
    assert client.post("/api/auth/register", base_url=origin, headers=proof, json=data).status_code == 201
    assert client.post("/api/auth/register", base_url=origin, headers=proof, json=data).status_code == 409
