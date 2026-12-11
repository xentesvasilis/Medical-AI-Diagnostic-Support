"""Small offline scanner for the explicitly allowlisted synthetic release."""
import argparse
import hashlib
import os
import re
import subprocess
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ALLOWLIST = ROOT / "release-allowlist.txt"
FINDINGS = {
    "provider_key": rb"(?<![\w-])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}|AIza[A-Za-z0-9_-]{35}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|(?:AKIA|ASIA)[A-Z0-9]{16}",
    "private_key": rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----",
    "credential_url": rb"(?i)\b(?:https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?)://[^/\s:@]+:[^/\s@]+@",
    "patient_identifier": rb"(?i)\bamka\b\s*[:=]?\s*\d{11}\b",
    "personal_path": rb"(?i)(?:[A-Z]:[\\/]+Users[\\/]+[^\\/\s\"'<>]+|/(?:home|Users)/[^/\s\"'<>]+)",
    "literal_secret": rb'''(?im)^[ \t]*(?:APP_SECRET_KEY|OPENAI_API_KEY|GEMINI_API_KEY|PASSWORD)[ \t]*=[ \t]*["']?[^ \t\r\n"'#][^\r\n]*''',
}


def run_git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args], stderr=subprocess.DEVNULL)


def read_allowlist(payload):
    names = {line for line in payload.decode("utf-8-sig").splitlines() if line}
    if not names or any(
        not re.fullmatch(r"[A-Za-z0-9._/-]+", name)
        or name.startswith("/") or Path(name).as_posix() != name
        or any(p in {"..", ".git", "instance", ".venv", "__pycache__"} for p in Path(name).parts)
        for name in names
    ):
        raise ValueError("Invalid release allowlist")
    return names


def scan(payload):
    if b"\0" in payload:
        return ["binary_content"]
    result = []
    try:
        payload.decode("utf-8-sig")
    except UnicodeError:
        result.append("non_utf8_content")
    return result + [category for category, pattern in FINDINGS.items() if re.search(pattern, payload)]


APPROVED_PNG = {
    "docs/screenshots/dashboard.png",
    "docs/screenshots/intake.png",
    "docs/screenshots/unavailable.png",
}


def approved_png(payload):
    """Accept the expected RGB screenshot format without metadata chunks."""
    if len(payload) > 2_000_000 or not payload.startswith(b"\x89PNG\r\n\x1a\n"):
        return False
    offset = 8
    chunks = []
    compressed = bytearray()
    while offset + 12 <= len(payload):
        size = struct.unpack_from(">I", payload, offset)[0]
        chunk = payload[offset + 4:offset + 8]
        end = offset + 8 + size
        if end + 4 > len(payload):
            return False
        data = payload[offset + 8:end]
        if zlib.crc32(chunk + data) != struct.unpack_from(">I", payload, end)[0]:
            return False
        offset = end + 4
        if not chunks:
            if chunk != b"IHDR" or size != 13:
                return False
            if struct.unpack(">IIBBBBB", data) != (1360, 820, 8, 2, 0, 0, 0):
                return False
        elif chunk == b"IDAT":
            compressed.extend(data)
        elif chunk == b"IEND" and size == 0 and offset == len(payload) and compressed:
            row_size = 1360 * 3 + 1
            total = 820 * row_size
            try:
                stream = zlib.decompressobj()
                rows = stream.decompress(compressed, total + 1)
            except zlib.error:
                return False
            return (
                len(rows) == total and stream.eof and not stream.unused_data
                and all(filter_value <= 4 for filter_value in rows[::row_size])
            )
        else:
            return False
        chunks.append(chunk)
    return False


def scan_asset(name, payload):
    if name in APPROVED_PNG:
        return [] if approved_png(payload) else ["unapproved_screenshot_data"]
    return scan(payload)




def git_blob_id(payload):
    return hashlib.sha1(f"blob {len(payload)}\0".encode() + payload).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--prohibited-blobs", type=Path, default=os.getenv("MEDICAL_PROHIBITED_BLOBS_FILE"))
    args = parser.parse_args()
    deny = set()
    if args.prohibited_blobs:
        deny = set(args.prohibited_blobs.read_text(encoding="ascii").split())
        if not deny or any(not re.fullmatch(r"[0-9a-f]{40}", oid) for oid in deny):
            raise ValueError("Invalid prohibited blob list")
    if args.staged:
        # Trust the allowlist already present in HEAD. During first installation use
        # the reviewed staged allowlist and scan every allowlisted staged file.
        try:
            allow = read_allowlist(run_git("show", "HEAD:release-allowlist.txt"))
            files = set(run_git("diff", "--cached", "--name-only", "--diff-filter=ACMRT", "-z").decode().split("\0")) - {""}
        except subprocess.CalledProcessError:
            allow = read_allowlist(run_git("show", ":release-allowlist.txt"))
            files = allow
        staged = set(run_git("diff","--cached","--name-only","--diff-filter=ACMRT","-z").decode().split("\0")) - {""}
        if staged - allow:
            print("Staged paths outside the reviewed release allowlist.")
            return 1
        modes = {
            entry.split(b"\t", 1)[1].decode("utf-8"): entry.split(b" ", 1)[0]
            for entry in run_git("ls-files", "-z", "--stage").split(b"\0") if entry
        }

        if set(modes) != allow:
            print("Staged inventory differs from the release allowlist.")
            return 1

        def read(name):
            if modes.get(name) not in (b"100644", b"100755"):
                raise ValueError("Only ordinary files may enter the release")
            return run_git("cat-file", "blob", ":" + name)
    else:
        allow = read_allowlist(ALLOWLIST.read_bytes())
        files = allow

        def read(name):
            path = ROOT / name
            if path.is_symlink() or path.resolve() != path or not path.is_file():
                raise ValueError("Allowlisted path is missing or unsafe")
            return path.read_bytes()
    counts = {}
    for name in sorted(files):
        payload = read(name)
        matches = scan_asset(name, payload)
        if git_blob_id(payload) in deny:
            matches.append("prohibited_historical_blob")
        for reason in matches:
            counts[reason] = counts.get(reason, 0) + 1
    print(f"Files checked: {len(files)}. Indicators: {counts}.")
    return bool(counts)


if __name__ == "__main__":
    raise SystemExit(main())


