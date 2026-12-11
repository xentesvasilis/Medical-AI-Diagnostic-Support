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
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
    return subprocess.check_output(
        ["git", "-C", str(ROOT), *args], env=env, stderr=subprocess.DEVNULL,
    )


def read_allowlist(payload):
    try:
        names = {line for line in payload.decode("utf-8-sig").splitlines() if line}
    except UnicodeError:
        raise ValueError("Invalid release allowlist") from None
    if not names or any(
        not re.fullmatch(r"[A-Za-z0-9._/-]+", name)
        or name.startswith("/") or Path(name).as_posix() != name
        or any(p.casefold() in {"..", ".git", "instance", ".venv", "__pycache__"} for p in Path(name).parts)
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


def committed_release():
    """Read the exact inventory and blob IDs for one resolved commit."""
    head = run_git("rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()
    entries = {}
    for entry in run_git("ls-tree", "-r", "-z", "--full-tree", head).split(b"\0"):
        if not entry:
            continue
        metadata, raw_name = entry.split(b"\t", 1)
        mode, kind, oid = metadata.split()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError("Committed inventory contains a non-file Git entry.")
        try:
            name = raw_name.decode("utf-8")
        except UnicodeError:
            raise ValueError("Committed inventory contains an invalid filename.") from None
        entries[name] = oid.decode("ascii")

    if ALLOWLIST.name not in entries:
        raise ValueError("The committed release allowlist is missing.")
    allow = read_allowlist(run_git("cat-file", "blob", entries[ALLOWLIST.name]))
    if set(entries) != allow:
        raise ValueError("Committed inventory differs from the release allowlist.")
    return entries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--staged", action="store_true", help="Check staged paths and index inventory.")
    scope.add_argument(
        "--committed", action="store_true",
        help="Check every blob in HEAD and require exact equality with its release allowlist.",
    )
    parser.add_argument("--prohibited-blobs", type=Path, default=os.getenv("MEDICAL_PROHIBITED_BLOBS_FILE"))
    args = parser.parse_args()
    deny = set()
    if args.prohibited_blobs:
        deny = set(args.prohibited_blobs.read_text(encoding="ascii").split())
        if not deny or any(not re.fullmatch(r"[0-9a-f]{40}", oid) for oid in deny):
            raise ValueError("Invalid prohibited blob list")
    if args.committed:
        try:
            entries = committed_release()
        except subprocess.CalledProcessError:
            print("Unable to read the committed release from Git.")
            return 1
        except ValueError as exc:
            print(exc)
            return 1
        files = set(entries)

        def read(name):
            return run_git("cat-file", "blob", entries[name])
    elif args.staged:
        try:
            proposed = read_allowlist(run_git("cat-file", "blob", ":release-allowlist.txt"))
            try:
                allow = read_allowlist(run_git("show", "HEAD:release-allowlist.txt"))
            except subprocess.CalledProcessError:
                allow = proposed
                files = allow
            else:
                changed = run_git("diff", "--cached", "--name-only", "--diff-filter=ACMRT", "-z")
                files = set(changed.decode("utf-8").split("\0")) - {""}
            if files - allow or proposed != allow:
                print("Staged paths or manifest changes outside the reviewed release allowlist.")
                return 1
            modes = {}
            for entry in run_git("ls-files", "-z", "--stage").split(b"\0"):
                if not entry:
                    continue
                metadata, name = entry.split(b"\t", 1)
                mode, _, stage = metadata.split()
                if mode not in (b"100644", b"100755") or stage != b"0":
                    raise ValueError("Invalid index file entry")
                modes[name.decode("utf-8")] = mode
            if set(modes) != allow:
                print("Staged inventory differs from the release allowlist.")
                return 1
        except (ValueError, subprocess.CalledProcessError):
            print("Unable to validate the staged release inventory.")
            return 1

        def read(name):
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
        try:
            payload = read(name)
        except (OSError, ValueError, subprocess.CalledProcessError):
            print("Unable to read a reviewed release file.")
            return 1
        matches = scan_asset(name, payload)
        if git_blob_id(payload) in deny:
            matches.append("prohibited_historical_blob")
        for reason in matches:
            counts[reason] = counts.get(reason, 0) + 1
    print(f"Files checked: {len(files)}. Indicators: {counts}.")
    return bool(counts)


if __name__ == "__main__":
    raise SystemExit(main())
