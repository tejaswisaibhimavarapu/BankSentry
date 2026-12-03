"""Static inspection used by the BankSentry attachment policy."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import stat
import struct
import zipfile
import zlib
from functools import lru_cache
from io import BytesIO
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

import joblib
import pandas as pd
from androguard.core.apk import APK
from androguard.core.dex import DEX
from loguru import logger

from attachment_policy import (
    ALLOWED, BLOCKED, EXECUTABLE_SUFFIXES, MAX_FILE_BYTES, UNVERIFIED, verdict,
)

from ordinary_formats import OFFICE_PARTS, ORDINARY_TYPES, check_office, check_ordinary

SUPPORTED_TYPES = {".apk": "apk", ".zip": "zip", **ORDINARY_TYPES}

logger.disable("androguard")
MODEL_PATH = Path(__file__).resolve().parent / "model" / "apk_random_forest.joblib"
MAX_ZIP_MEMBERS = 200
MAX_ZIP_DIRECTORY_BYTES = 128 * 1024
MAX_APK_MEMBERS = 4096
MAX_APK_DIRECTORY_BYTES = 512 * 1024
MAX_APK_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_ZIP_UNCOMPRESSED = 32 * 1024 * 1024
MAX_EMBEDDED_APKS = 5
MAX_APK_DEX_BYTES = 8 * 1024 * 1024
MAX_ZIP_RATIO = 200
ZIP_LIMITATION = (
    "Checks member paths, type, size, readability and CRC, UTF-8 text, and embedded APKs. "
    "Text meaning and arbitrary nested archives are outside this inspection."
)
APK_LIMITATION = (
    "Static manifest permissions, intents and DEX method references only. "
    "Runtime behavior, signatures, resources and full Drebin feature parity are outside this inspection."
)
URL_LIMITATION = "URL address heuristics only. BankSentry does not open the page or follow redirects."


@lru_cache(maxsize=1)
def _artifact_digest():
    return "sha256:" + hashlib.sha256(MODEL_PATH.read_bytes()).hexdigest()


def model_digest():
    try:
        return _artifact_digest()
    except OSError:
        return "unavailable"


@lru_cache(maxsize=1)
def load_model_and_features():
    artifact = MODEL_PATH.read_bytes()
    if "sha256:" + hashlib.sha256(artifact).hexdigest() != model_digest():
        raise RuntimeError("Model changed during operation; restart BankSentry")
    bundle = joblib.load(BytesIO(artifact))
    return bundle["model"], bundle["features"], bundle["threshold"]


def model_version(scan_type):
    # A ZIP can contain APKs.
    return model_digest() if scan_type in {"apk", "zip"} else "none"


def validated_url(value):
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if (
        not candidate.isascii() or len(candidate) > 2048
        or re.search(r"[\x00-\x20\x7f\\]", candidate)
        or re.search(r"%(?![0-9a-fA-F]{2})", candidate)
        or not re.match(r"^https?://", candidate, re.IGNORECASE)
    ):
        return None
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname
        if not host or "@" in parsed.netloc or parsed.port == 0 or parsed.netloc.endswith(":"):
            return None
        if "[" in parsed.netloc:
            ipaddress.IPv6Address(host)
            if not re.fullmatch(r"\[[0-9a-fA-F:.]+\](?::[0-9]+)?", parsed.netloc):
                return None
        elif not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
            for part in host.removesuffix(".").split(".")
        ):
            return None
        else:
            last_label = host.removesuffix(".").rsplit(".", 1)[-1]
            if len(host) > 253:
                return None
            if re.fullmatch(r"[0-9]+|0x[0-9a-f]*", last_label):
                if str(ipaddress.IPv4Address(host)) != host:
                    return None
    except ValueError:
        return None
    return parsed.geturl()


def analyze_link(url):
    candidate = validated_url(url)
    if candidate is None:
        return verdict(UNVERIFIED, "invalid_url", "Enter an explicit, valid HTTP(S) URL.",
                       "url", URL_LIMITATION, url=None)
    parsed = urlsplit(candidate)
    host = parsed.hostname
    searchable = f"{host}{parsed.path}?{parsed.query}".lower()
    terms = {
        "login": 12, "signin": 12, "verify": 12, "verification": 12, "secure": 8,
        "account": 8, "update": 8, "credential": 15, "password": 15, "otp": 18,
        "wallet": 10, "bank": 10, "payment": 10,
    }
    matched = [term for term in terms if term in searchable]
    indicators = [
        (matched, min(40, sum(terms[term] for term in matched)),
         "Phishing-related terms include " + ", ".join(matched[:5])),
        (any(part.startswith("xn--") for part in host.split(".")), 20, "Punycode domain"),
        (re.fullmatch(r"[\d.]+", host) or ":" in host, 20, "IP address or numeric host"),
        (len(candidate) > 180, 15, "Unusually long address"),
        (len(host.split(".")) > 4, 10, "Deep subdomain structure"),
        (parsed.port not in {80, 443, None}, 10, "Non-standard web port"),
        ("%" in candidate or "//" in parsed.path, 8, "Encoded or nested path"),
        (host in {"bit.ly", "tinyurl.com", "t.co", "is.gd"}, 25, "URL shortener"),
        (parsed.scheme == "http", 10, "Unencrypted HTTP"),
    ]
    score = min(100, sum(points for present, points, _ in indicators if present))
    reasons = [reason for present, _, reason in indicators if present]
    blocked = score >= 50
    return verdict(
        BLOCKED if blocked else ALLOWED, "url_heuristic_threshold" if blocked else "url_below_threshold",
        "The address reached the heuristic blocking threshold." if blocked else "The address is below the heuristic blocking threshold.",
        "url", URL_LIMITATION, url=candidate, risk_score=score,
        indicators=reasons,
    )


class InspectionStop(Exception):
    def __init__(self, state, code, reason):
        self.state = state
        self.code = code
        self.reason = reason


def require(condition, code, reason, state=UNVERIFIED):
    if not condition:
        raise InspectionStop(state, code, reason)


def preflight(archive, count, declared_type):
    infos = archive.infolist()
    require(len(infos) == count, "archive_entry_count_mismatch",
            f"Directory declares {count} entries but contains {len(infos)}.")
    expanded_size = sum(info.file_size for info in infos)
    require(expanded_size <= MAX_ZIP_UNCOMPRESSED, "archive_size_limit",
            f"Expanded archive has {expanded_size:,} bytes. The limit is {MAX_ZIP_UNCOMPRESSED:,} bytes.")
    names = set()
    for info in infos:
        require(not info.is_dir() or info.file_size == 0,
                "malformed_directory_entry", "Directory entries must be empty.")
        name = info.orig_filename.replace("\\", "/")
        path = PurePosixPath(name)
        require(
            not path.is_absolute() and ".." not in path.parts and ":" not in name and "\x00" not in name,
            "unsafe_archive_path", "A member uses an unsafe archive path.", BLOCKED,
        )
        # APK readers use case-sensitive names. ZIPs can be extracted on case-insensitive filesystems.
        name_key = str(path) if declared_type == "apk" else str(path).casefold()
        require(name_key not in names, "duplicate_archive_entry",
                "Archive contains ambiguous duplicate member paths.")
        names.add(name_key)
        kind = stat.S_IFMT(info.external_attr >> 16)
        require(kind in {0, stat.S_IFREG, stat.S_IFDIR}, "special_archive_entry",
                "Archive contains a link or another special entry.", BLOCKED)
        require(not info.flag_bits & 1, "archive_encrypted_entry", "Archive contains an encrypted member.")
        require(info.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED},
                "archive_compression_unsupported", "Archive contains an unsupported compression method.")
        ratio = info.file_size / max(1, info.compress_size)
        require(ratio <= MAX_ZIP_RATIO, "archive_ratio_limit",
                f"A member has a compression ratio of {ratio:.1f}:1. The limit is {MAX_ZIP_RATIO}:1.")
    return infos


def archive_member_count(data, declared_type):
    # Validate the bounded central directory before ZipFile allocates entry objects.
    require(data.startswith((b"PK\x03\x04", b"PK\x05\x06")),
            "archive_header_unsupported", "Archive does not begin with a supported ZIP header.")
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 65557))
    require(end >= 0 and len(data) >= end + 22, "archive_directory_missing",
            "End-of-central-directory record is missing or incomplete.")
    _, disk, central_disk, disk_count, count, size, offset, comment = struct.unpack_from("<4s4H2LH", data, end)
    require(data[end - 20:end - 16] != b"PK\x06\x07" and count != 0xFFFF
            and size != 0xFFFFFFFF and offset != 0xFFFFFFFF,
            "archive_zip64_unsupported", "ZIP64 archives are outside the supported format.")
    require(disk == central_disk == 0, "archive_multidisk_unsupported", "Split archives are outside the supported format.")
    require(disk_count == count, "archive_entry_count_mismatch", "Central directory entry counts disagree.")
    require(count > 0, "archive_empty", "Archive contains no entries.")
    is_apk = declared_type == "apk"
    member_limit = MAX_APK_MEMBERS if is_apk else MAX_ZIP_MEMBERS
    directory_limit = MAX_APK_DIRECTORY_BYTES if is_apk else MAX_ZIP_DIRECTORY_BYTES
    require(count <= member_limit, "archive_entry_limit",
            f"{declared_type.upper()} has {count:,} entries. The limit is {member_limit:,}.")
    require(size <= directory_limit, "archive_directory_size_limit",
            f"{declared_type.upper()} central directory has {size:,} bytes. The limit is {directory_limit:,} bytes.")
    require(offset + size == end, "archive_directory_offset",
            "Central directory offset and size do not match its end record.")
    require(end + 22 + comment == len(data), "archive_comment_length",
            "Archive comment length does not match the remaining bytes.")
    return count


def detected_format(data):
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if data.startswith((b"MZ", b"\x7fELF", b"#!", b"dex\n", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")):
        return "executable"
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError:
        return "binary"
    return "text" if all(char.isprintable() or char in "\t\r\n" for char in text) else "binary"


def _normalise_feature(value):
    value = value.replace("/", ".").replace(";", "").replace("->", ".")
    if value.startswith(("Landroid.", "Ljava.", "Ljavax.", "Ldalvik.")):
        value = value[1:]
    return re.sub(r"[^a-zA-Z0-9_.]", "", value).lower()


def _apk_analysis(data, archive, infos):
    manifest = archive.getinfo("AndroidManifest.xml")
    require(0 < manifest.file_size <= MAX_APK_MANIFEST_BYTES, "apk_manifest_size",
            f"APK manifest must be between 1 and {MAX_APK_MANIFEST_BYTES:,} bytes.")
    dex_entries = [info for info in infos if re.fullmatch(r"classes(?:[2-9]|[1-9]\d+)?\.dex", info.filename)]
    require(any(info.filename == "classes.dex" and info.file_size > 0 for info in dex_entries),
            "apk_primary_dex_missing", "APK has no nonempty primary classes.dex.")
    require(len(dex_entries) <= 8, "apk_dex_count_limit",
            f"APK has {len(dex_entries)} DEX entries. The limit is 8.")
    dex_size = sum(info.file_size for info in dex_entries)
    require(dex_size <= MAX_APK_DEX_BYTES, "apk_dex_size_limit",
            f"APK DEX entries total {dex_size:,} bytes. The limit is {MAX_APK_DEX_BYTES:,} bytes.")
    for info in infos:
        if info not in dex_entries:
            archive.read(info)  # Verify readability and CRC of bounded resources.
    try:
        apk = APK(data, raw=True)
        require(apk.is_valid_APK() and apk.get_package(), "malformed_apk", "Android manifest parsing was incomplete.")
        permissions = {item.rsplit(".", 1)[-1].lower() for item in apk.get_permissions()}
        intents = {
            element.get("{http://schemas.android.com/apk/res/android}name", "").lower()
            for element in apk.get_android_manifest_xml().iter("action")
        }
        references = set()
        method_count = 0
        for info in dex_entries:
            dex = DEX(archive.read(info))
            for method in dex.get_methods():
                method_count += 1
                require(method_count <= 100_000, "apk_method_limit", "APK has too many method references.")
                owner, name = method.get_class_name(), method.get_name()
                references.update(_normalise_feature(value) for value in (owner, name, f"{owner}.{name}"))
    except (InspectionStop, OSError, MemoryError):
        raise
    except Exception:
        raise InspectionStop(UNVERIFIED, "malformed_apk", "Android manifest or DEX parsing was incomplete.") from None
    model, features, threshold = load_model_and_features()
    values = [int(name.lower() in permissions | intents or _normalise_feature(name) in references) for name in features]
    vector = pd.DataFrame([values], columns=features, dtype="float32")
    probability = float(model.predict_proba(vector)[0][list(model.classes_).index(1)])
    require(0 <= probability <= 1 and 0 <= threshold <= 1, "invalid_model_result", "APK inference returned an invalid value.")
    blocked = probability >= threshold
    return verdict(
        BLOCKED if blocked else ALLOWED, "apk_model_threshold" if blocked else "apk_below_threshold",
        f"Static APK classifier score {probability:.2%}. Blocking threshold {threshold:.2%}.",
        "apk", APK_LIMITATION, model_score=probability, model_threshold=threshold,
        matched_features=sum(values), inspected_dex=len(dex_entries),
    )


def _zip_analysis(archive, infos):
    files = [info for info in infos if not info.is_dir()]
    apks = [info for info in files if Path(info.filename).suffix.lower() == ".apk"]
    if len(apks) > MAX_EMBEDDED_APKS:
        return verdict(UNVERIFIED, "embedded_apk_limit", "ZIP contains more than five embedded APKs.",
                       "zip", ZIP_LIMITATION, embedded_apk_count=len(apks))
    nested = []
    for info in files:
        suffix = Path(info.filename).suffix.lower()
        require(suffix not in EXECUTABLE_SUFFIXES, "unsupported_executable",
                "A ZIP member has an unsupported executable type.", BLOCKED)
        data = archive.read(info)
        if suffix == ".apk":
            nested.append(inspect_bytes(data, "apk"))
            continue
        detected = detected_format(data)
        require(detected != "executable", "unsupported_executable",
                "A ZIP member contains an unsupported executable format.", BLOCKED)
        require(suffix == ".txt" and detected == "text", "unsupported_member",
                "A ZIP member is neither a verified UTF-8 text file nor a supported APK.")
    failed = next((item for item in nested if item["decision"] == BLOCKED), None)
    failed = failed or next((item for item in nested if item["decision"] != ALLOWED), None)
    if failed:
        return verdict(failed["decision"], "embedded_" + failed["reason_codes"][0],
                       "Embedded APK inspection reported the following. " + failed["explanation"], "zip", ZIP_LIMITATION,
                       embedded_apk_count=len(apks), embedded_results=nested,
                       retryable=any(item.get("retryable") for item in nested))
    return verdict(ALLOWED, "zip_inspected", f"Inspected {len(files)} files in the ZIP, including {len(apks)} APKs.",
                   "zip", ZIP_LIMITATION, embedded_apk_count=len(apks), embedded_results=nested)


def _ordinary_verdict(data, kind, detected):
    if kind in OFFICE_PARTS:
        require(detected == "zip", "format_mismatch", "Contents do not match the selected Office document format.")
        count = archive_member_count(data, kind)
        with zipfile.ZipFile(BytesIO(data)) as archive:
            infos = preflight(archive, count, kind)
            require(check_office(archive, infos, kind, EXECUTABLE_SUFFIXES),
                    "format_mismatch", "The archive is outside the supported Office document format.")
        explanation = "Office document format validated."
    else:
        matches = detected == "text" if kind == "text" else check_ordinary(data, kind)
        require(matches and not zipfile.is_zipfile(BytesIO(data)), "format_mismatch",
                "Contents do not match the selected file format, or contain a ZIP archive.")
        explanation = "File format validated."
    code = "text_verified" if kind == "text" else "format_validated"
    return verdict(ALLOWED, code, explanation, kind, "No malware scan performed.", ordinary=True)


def validate_ordinary_bytes(data, kind):
    """Validate upload structure without invoking APK or ZIP inspection."""
    if len(data) > MAX_FILE_BYTES:
        return verdict(UNVERIFIED, "file_limit", "Attachment exceeds the inspection size limit.")
    try:
        detected = detected_format(data)
        require(detected != "executable", "unsupported_executable",
                "This executable format is outside the supported scope.", BLOCKED)
        return _ordinary_verdict(data, kind, detected)
    except InspectionStop as stop:
        return verdict(stop.state, stop.code, stop.reason)
    except (zipfile.BadZipFile, EOFError, NotImplementedError, zlib.error):
        return verdict(UNVERIFIED, "invalid_archive", "Office archive contents could not be verified.")
    except Exception:
        return verdict(UNVERIFIED, "format_validation_failed", "The server could not verify this file format.")


def inspect_bytes(data, declared_type):
    if declared_type in ORDINARY_TYPES.values():
        return validate_ordinary_bytes(data, declared_type)
    if len(data) > MAX_FILE_BYTES:
        return verdict(UNVERIFIED, "file_limit", "Attachment exceeds the inspection size limit.")
    detected = detected_format(data)
    limitation = {"zip": ZIP_LIMITATION, "apk": APK_LIMITATION}.get(declared_type)
    try:
        require(detected != "executable" and declared_type != "executable", "unsupported_executable",
                "This executable format is outside the supported scope.", BLOCKED)
        require(declared_type in SUPPORTED_TYPES.values(), "unsupported_type", "This attachment format is outside the supported scope.")
        require(detected == "zip", "format_mismatch", "Contents do not match the declared archive format.")
        count = archive_member_count(data, declared_type)
        with zipfile.ZipFile(BytesIO(data)) as archive:
            infos = preflight(archive, count, declared_type)
            if "AndroidManifest.xml" in archive.namelist():
                detected = "apk"
            require(detected == declared_type, "format_mismatch", "The archive type does not match its declared type.")
            return _apk_analysis(data, archive, infos) if detected == "apk" else _zip_analysis(archive, infos)
    except InspectionStop as stop:
        return verdict(stop.state, stop.code, stop.reason, detected, limitation)
    except (zipfile.BadZipFile, EOFError, NotImplementedError, zlib.error):
        return verdict(UNVERIFIED, "invalid_archive", "Archive contents could not be read or verified.", detected, limitation)
    except Exception:
        return verdict(UNVERIFIED, "scanner_error", "Inspection failed and can be retried.",
                       detected, limitation, retryable=True)


def scan_type(filename):
    suffix = Path(filename).suffix.lower()
    return "executable" if suffix in EXECUTABLE_SUFFIXES else SUPPORTED_TYPES.get(suffix, "unsupported")


def analyze_file(file_path):
    with open(file_path, "rb") as stream:
        data = stream.read(MAX_FILE_BYTES + 1)
    return inspect_bytes(data, scan_type(file_path))
