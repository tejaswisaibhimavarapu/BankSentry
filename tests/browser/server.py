"""Temporary Flask server and scan timing for the browser picker test."""

import json
import os
import threading
import time
import wave
from urllib.parse import parse_qs, urlsplit
from pathlib import Path
from zipfile import ZipFile

from PIL import Image
from werkzeug.serving import make_server

import app
from ordinary_formats import OFFICE_NAMESPACES, OFFICE_PARTS, PACKAGE_NS


def ordinary_fixtures(directory):
    Image.new("RGB", (180, 360), "teal").save(directory / "tall.png")
    image = Image.new("RGB", (64, 48), "blue")
    for suffix, format_name in [("jpg", "JPEG"), ("png", "PNG"), ("webp", "WEBP"), ("pdf", "PDF")]:
        image.save(directory / f"sample.{suffix}", format_name)
    image.save(directory / "sample.gif", save_all=True,
               append_images=[Image.new("RGB", image.size, "red")], duration=200, loop=0)
    (directory / "sample.txt").write_text("Harmless browser fixture.", encoding="utf-8")
    with wave.open(str(directory / "sample.wav"), "wb") as audio:
        audio.setparams((1, 2, 8000, 0, "NONE", "not compressed"))
        audio.writeframes(bytes(8000))
    for kind, (part, root, subtype) in OFFICE_PARTS.items():
        with ZipFile(directory / f"sample.{kind}", "w") as archive:
            namespace = f"http://schemas.openxmlformats.org/{OFFICE_NAMESPACES[kind]}/2006/main"
            document = {
                "docx": "<body><p><r><t>Harmless test document</t></r></p></body>",
                "xlsx": "<sheets/>",
                "pptx": "<sldIdLst/>",
            }[kind]
            archive.writestr(part, f'<{root} xmlns="{namespace}">{document}</{root}>')
            archive.writestr("[Content_Types].xml",
                             f'<Types xmlns="{PACKAGE_NS}content-types">'
                             '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                             f'<Override PartName="/{part}" ContentType="application/vnd.openxmlformats-officedocument.{subtype}.main+xml"/></Types>')
            archive.writestr("_rels/.rels",
                             f'<Relationships xmlns="{PACKAGE_NS}relationships"><Relationship Id="rId1" Target="{part}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"/></Relationships>')


def retention_examples(directory):
    alice, bob = (app.DEMO_USERS[i][2] for i in (0, 1))
    conversation = "dm:" + ":".join(sorted((alice, bob)))
    files = {
        "a" * 32: ("Older demo.apk", (Path(__file__).parents[1] / "fixtures/androguard-TestActivity.apk").read_bytes()),
        "b" * 32: ("Missing history.zip", (directory / "alice.zip").read_bytes()),
        "c" * 32: ("Still here.zip", (directory / "bob.zip").read_bytes()),
    }
    for attachment_id, (name, data) in files.items():
        app.commit_attachment(
            (attachment_id, conversation, alice, bob, "banksentry:alice"), name, data, False
        )
    primary, legacy = app.attachment_storage_paths("a" * 32)
    primary.rename(legacy)
    app.attachment_path("b" * 32).unlink()
    with app.get_db() as db:
        db.execute("UPDATE attachments SET expires_at = 0")
        db.execute("UPDATE attachments SET removed_at = 1 WHERE id IN (?, ?)", ("a" * 32, "b" * 32))
    app.initialize_database()


def inspection_examples():
    fixture = (Path(__file__).parents[1] / "fixtures/androguard-TestActivity.apk").read_bytes()
    alice, bob = (app.DEMO_USERS[i][2] for i in (0, 1))
    chat = "dm:" + ":".join(sorted((alice, bob)))
    for sender, receiver, owner, prefix in ((alice, bob, "alice", "a"), (bob, alice, "bob", "b")):
        app.commit_attachment((prefix * 32, chat, sender, receiver, "banksentry:" + owner),
                              f"History-{owner}.apk", fixture, False)
        with app.get_db() as db:
            app.create_message(db, (prefix * 31 + "e", chat, sender, receiver, "banksentry:" + owner),
                               "text", f"Previously shared https://example.org/{owner}")


def controlled_klipy_catalog(url):
    path = urlsplit(url)
    query = parse_qs(path.query)
    assert path.netloc == "api.klipy.com" and "/gifs/" in path.path
    assert len(query["customer_id"][0]) == 32 and query["format_filter"] == ["gif"]
    term = query.get("q", [""])[0]
    assert path.path.endswith("/search" if term else "/trending")
    if term == "unavailable":
        raise OSError("Controlled provider outage.")
    page = int(query["page"][0])
    data = []
    if term != "nothing here":
        names = ["Trending wave", "Trending smile"] if not term else [f"Search wave page {page}"]
        for index, title in enumerate(names):
            slug = f"controlled-{page}-{index}"
            data.append({"slug": slug, "title": title, "type": "gif", "file": {
                "sm": {"gif": {"url": f"https://static.klipy.com/ii/banksentry-controlled/{slug}-preview.gif"}},
                "md": {"gif": {"url": f"https://static.klipy.com/ii/banksentry-controlled/{slug}.gif"}},
            }})
    return {"result": True, "data": {"data": data, "has_next": bool(term and page == 1 and data)}}


def main():
    directory = Path(os.environ["BANKSENTRY_BROWSER_TEST_DIR"])
    ordinary_fixtures(directory)
    slow_digest = os.environ["BANKSENTRY_TEST_SLOW_DIGEST"]
    for name in ("alice", "bob"):
        with ZipFile(directory / (name + ".zip"), "w") as archive:
            archive.writestr("readme.txt", "Harmless browser test ZIP sent by " + name)

    with ZipFile(directory / "policy-denied.zip", "w") as archive:
        archive.writestr("policy-example.sh", "Harmless text. The suffix triggers policy.")

    inspect = app.scan_bytes
    output_lock = threading.Lock()

    def measured_scan(data, identity):
        delay = float(os.environ.get("BANKSENTRY_TEST_SCAN_DELAY", "2")) if identity[0] == slow_digest else 0
        start = time.perf_counter()
        if delay:
            time.sleep(delay)
        scan_started = time.perf_counter()
        result = inspect(data, identity)
        end = time.perf_counter()
        with output_lock:
            print(json.dumps({
                "event": "scan", "digest": identity[0],
                "verdict_ms": round((end - start) * 1000, 1),
                "inspection_ms": round((end - scan_started) * 1000, 1),
                "cache_hit": result.get("cache_hit", False),
                "injected_delay_ms": delay * 1000,
            }), flush=True)
        return result

    app.scan_bytes = measured_scan
    if os.environ.get("BANKSENTRY_BROWSER_RETENTION") == "1":
        retention_examples(directory)
    if os.environ.get("BANKSENTRY_BROWSER_INSPECTION") == "1":
        inspection_examples()
    if os.environ.get("BANKSENTRY_BROWSER_KLIPY") == "1":
        app.gif_provider.read_catalog = controlled_klipy_catalog
    server = make_server("127.0.0.1", int(os.environ.get("BANKSENTRY_BROWSER_PORT", "0")), app.app, threaded=True)
    print(json.dumps({"event": "ready", "port": server.port}), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
