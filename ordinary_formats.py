"""Bounded format checks for ordinary files. These checks do not scan for malware."""

import struct
import wave
from io import BytesIO
from xml.etree import ElementTree

from PIL import Image, UnidentifiedImageError

IMAGE_FORMATS = {"jpeg": "JPEG", "png": "PNG", "webp": "WEBP", "gif": "GIF"}
OFFICE_PARTS = {
    "docx": ("word/document.xml", "document", "wordprocessingml.document"),
    "xlsx": ("xl/workbook.xml", "workbook", "spreadsheetml.sheet"),
    "pptx": ("ppt/presentation.xml", "presentation", "presentationml.presentation"),
}
PACKAGE_NS = "http://schemas.openxmlformats.org/package/2006/"
OFFICE_NAMESPACES = {
    "docx": "wordprocessingml", "xlsx": "spreadsheetml", "pptx": "presentationml",
}
ORDINARY_TYPES = {
    ".jpg": "jpeg", ".jpeg": "jpeg", ".png": "png", ".webp": "webp", ".gif": "gif",
    ".pdf": "pdf", ".txt": "text", ".docx": "docx", ".xlsx": "xlsx", ".pptx": "pptx",
    ".wav": "wav", ".mp4": "mp4", ".webm": "webm",
}
MEDIA_TYPES = {
    "jpeg": "image/jpeg", "png": "image/png", "webp": "image/webp", "gif": "image/gif",
    "wav": "audio/wav", "mp4": "video/mp4", "webm": "video/webm",
}
CONTENT_TYPES = {
    **MEDIA_TYPES, "pdf": "application/pdf", "text": "text/plain",
    **{kind: "application/vnd.openxmlformats-officedocument." + parts[2]
       for kind, parts in OFFICE_PARTS.items()},
}


def check_image(data, kind):
    with Image.open(BytesIO(data), formats=[IMAGE_FORMATS[kind]]) as image:
        width, height = image.size
        if width * height > 12_000_000:
            return False
        image.verify()
    with Image.open(BytesIO(data), formats=[IMAGE_FORMATS[kind]]) as image:
        total = 0
        for frame in range(257):
            try:
                image.seek(frame)
            except EOFError:
                return frame > 0
            total += image.width * image.height
            if frame == 256 or total > 96_000_000:
                return False
            image.load()
    return False


def check_wav(data):
    if not (data.startswith(b"RIFF") and data[8:12] == b"WAVE"):
        return False
    with wave.open(BytesIO(data), "rb") as audio:
        if not 1 <= audio.getnchannels() <= 2 or not 8000 <= audio.getframerate() <= 192000:
            return False
        frames = audio.getnframes()
        expected = frames * audio.getnchannels() * audio.getsampwidth()
        return 0 < expected <= len(data) and len(audio.readframes(frames)) == expected


def check_mp4(data):
    offset = 0
    boxes = set()
    for _ in range(2048):
        if offset == len(data):
            return {"ftyp", "moov", "mdat"} <= boxes
        if offset + 8 > len(data):
            return False
        size, tag = struct.unpack_from(">I4s", data, offset)
        if size < 8 or offset + size > len(data) or (offset == 0 and (tag != b"ftyp" or size < 16)):
            return False
        if tag in (b"ftyp", b"moov", b"mdat") and size <= 8:
            return False
        boxes.add(tag.decode("ascii", errors="replace"))
        offset += size
    return False


def ebml_size(data, offset):
    if offset >= len(data) or not data[offset]:
        raise ValueError("Missing EBML size")
    width = 9 - data[offset].bit_length()
    if offset + width > len(data):
        raise ValueError("Truncated EBML size")
    value = int.from_bytes(data[offset:offset + width], "big") & ((1 << (7 * width)) - 1)
    return value, offset + width


def check_webm(data):
    if not data.startswith(b"\x1a\x45\xdf\xa3"):
        return False
    header_size, offset = ebml_size(data, 4)
    end = offset + header_size
    if end + 5 > len(data) or header_size > 4096:
        return False
    is_webm = False
    while offset < end:
        ident_start = offset
        _, offset = ebml_size(data, offset)
        tag = data[ident_start:offset]
        size, offset = ebml_size(data, offset)
        if offset + size > end:
            return False
        if tag == b"\x42\x82":
            is_webm = data[offset:offset + size] == b"webm"
        offset += size
    if not is_webm or data[end:end + 4] != b"\x18\x53\x80\x67":
        return False
    size, body = ebml_size(data, end + 4)
    unknown_length = (size & (size + 1)) == 0 and size > len(data)
    return body < len(data) and (unknown_length or body + size == len(data)) and b"\x1f\x43\xb6\x75" in data[body:]


def check_ordinary(data, kind):
    try:
        if kind in IMAGE_FORMATS:
            return check_image(data, kind)
        if kind == "pdf":
            return data.startswith((b"%PDF-1.", b"%PDF-2.")) and data.rstrip().endswith(b"%%EOF")
        if kind == "wav":
            return check_wav(data)
        if kind == "mp4":
            return check_mp4(data)
        if kind == "webm":
            return check_webm(data)
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, EOFError, ValueError, wave.Error, struct.error):
        return False
    return False


def office_xml(archive, part, maximum):
    if archive.getinfo(part).file_size > maximum:
        raise ValueError("Office XML part is too large")
    data = archive.read(part)
    # Reject DTDs even when the XML is encoded in UTF-16.
    if b"<!DOCTYPE" in data.replace(b"\x00", b"").upper():
        raise ValueError("Office XML contains a DTD")
    return ElementTree.fromstring(data)


def check_office(archive, infos, kind, executable_suffixes):
    main_part, root_name, subtype = OFFICE_PARTS[kind]
    if not {"[Content_Types].xml", "_rels/.rels", main_part} <= set(archive.namelist()):
        return False
    for info in infos:
        name = info.filename.lower()
        suffix = "." + name.rsplit(".", 1)[-1] if "." in name else ""
        if name in {"androidmanifest.xml", "classes.dex"} or "vbaproject" in name or suffix in executable_suffixes | {".apk", ".zip"}:
            return False
    try:
        content = office_xml(archive, "[Content_Types].xml", 256 * 1024)
        relationships = office_xml(archive, "_rels/.rels", 256 * 1024)
        main = office_xml(archive, main_part, 8 * 1024 * 1024)
        main_type = "application/vnd.openxmlformats-officedocument." + subtype + ".main+xml"
        return (
            main.tag in {
                f"{{http://schemas.openxmlformats.org/{OFFICE_NAMESPACES[kind]}/2006/main}}{root_name}",
                f"{{http://purl.oclc.org/ooxml/{OFFICE_NAMESPACES[kind]}/main}}{root_name}",
            }
            and content.tag == f"{{{PACKAGE_NS}content-types}}Types"
            and relationships.tag == f"{{{PACKAGE_NS}relationships}}Relationships"
            and any(part.get("PartName") == "/" + main_part and part.get("ContentType") == main_type
                    for part in content.findall(f"{{{PACKAGE_NS}content-types}}Override"))
            and any(rel.get("Target", "").lstrip("/") == main_part and rel.get("Type") in {
                        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
                        "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument",
                    }
                    and rel.get("TargetMode") != "External"
                    for rel in relationships.findall(f"{{{PACKAGE_NS}relationships}}Relationship"))
            and archive.testzip() is None
        )
    except (ElementTree.ParseError, ValueError):
        return False
