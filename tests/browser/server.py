"""Temporary Flask server and scan timing for the browser picker test."""

import json
import os
import threading
import time
from pathlib import Path
from zipfile import ZipFile

from werkzeug.serving import make_server

import app


def main():
    directory = Path(os.environ["BANKSENTRY_BROWSER_TEST_DIR"])
    slow_digest = os.environ["BANKSENTRY_TEST_SLOW_DIGEST"]
    for name in ("alice", "bob"):
        with ZipFile(directory / (name + ".zip"), "w") as archive:
            archive.writestr("readme.txt", "Harmless browser test ZIP sent by " + name)

    with ZipFile(directory / "policy-denied.zip", "w") as archive:
        archive.writestr("policy-example.sh", "Harmless text. The suffix triggers policy.")

    inspect = app.scan_bytes
    output_lock = threading.Lock()

    def measured_scan(data, identity):
        delay = 2 if identity[0] == slow_digest else 0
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
    server = make_server("127.0.0.1", 0, app.app, threaded=True)
    print(json.dumps({"event": "ready", "port": server.port}), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
