"""Shared verdicts for attachment inspection, presentation, and download."""

POLICY_VERSION = "banksentry-attachment-v3"
ALLOWED = "allowed"
BLOCKED = "blocked"
PENDING = "pending"
UNVERIFIED = "unverified"

MAX_FILE_BYTES = 12 * 1024 * 1024
SUPPORTED_TYPES = {".apk": "apk", ".zip": "zip", ".txt": "text"}
EXECUTABLE_SUFFIXES = {
    ".app", ".bat", ".bash", ".bin", ".cmd", ".com", ".dll", ".dex", ".elf", ".exe",
    ".hta", ".jar", ".js", ".lnk", ".msi", ".ps1", ".py", ".scr", ".sh", ".so", ".vbe", ".vbs",
}


def verdict(state, code, reason, detected_type="unknown", limitation=None, **details):
    return {
        "decision": state,
        "reason_codes": [code],
        "reasons": [reason],
        "explanation": reason,
        "detected_type": detected_type,
        "limitation": limitation,
        **details,
    }


def download_allowed(result):
    return result.get("decision") == ALLOWED
