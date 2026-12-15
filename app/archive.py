import io
import re
import stat
import struct
import zipfile
import zlib
from pathlib import Path

from .config import MAX_ARCHIVE

MAX_FILES = 4000
MAX_EXPANDED = 60 * 1024 * 1024
MAX_RATIO = 200
MAX_PATH_BYTES = 1024
MAX_PATH_DEPTH = 32
MAX_DIRECTORY_BYTES = 4 * 1024 * 1024
IGNORED = {".git", ".venv", "venv", "node_modules", "__pycache__", ".next", "vendor", "dist", "build", "__MACOSX"}
WINDOWS_RESERVED = re.compile(r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", re.I)


class ScanError(ValueError):
    pass


def validate_zip_directory(payload):
    """Count bounded central-directory records before ZipFile allocates ZipInfo objects.

    ZIP64/multi-volume archives are unnecessary for the supported size limits.
    Check actual records too: an attacker can lie about the EOCD entry count.
    """
    end = payload.rfind(b"PK\x05\x06", max(0, len(payload) - 65557))
    if end < 0 or end + 22 > len(payload):
        raise ScanError("The ZIP has an invalid directory.")
    _, disk, directory_disk, disk_count, count, size, start, comment = struct.unpack_from("<4s4H2IH", payload, end)
    if (
        disk or directory_disk or disk_count != count or not 1 <= count <= MAX_FILES
        or size > MAX_DIRECTORY_BYTES or start + size != end or end + 22 + comment != len(payload)
        or payload[max(0, end - 20):max(0, end - 16)] == b"PK\x06\x07"
    ):
        raise ScanError("The ZIP directory exceeds scan limits or uses an unsupported archive format.")
    actual = 0
    position = start
    while position < end:
        actual += 1
        if actual > MAX_FILES or position + 46 > end or payload[position:position + 4] != b"PK\x01\x02":
            raise ScanError("The ZIP has too many entries or an invalid directory.")
        name_size, extra_size, comment_size, disk_start = struct.unpack_from("<4H", payload, position + 28)
        compression = struct.unpack_from("<H", payload, position + 10)[0]
        if not 1 <= name_size <= MAX_PATH_BYTES or disk_start or compression not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
            raise ScanError("Use a ZIP with ordinary paths and stored or Deflate compression.")
        position += 46 + name_size + extra_size + comment_size
        if position > end:
            raise ScanError("The ZIP has an invalid directory.")
    if actual != count:
        raise ScanError("The ZIP directory entry count is inconsistent.")


def archive_entries(zipped):
    members = zipped.infolist()
    if not members or len(members) > MAX_FILES:
        raise ScanError("The archive is empty or exceeds the 4,000-entry limit.")
    if sum(entry.file_size for entry in members) > MAX_EXPANDED:
        raise ScanError("The expanded archive exceeds 60 MiB.")
    seen = set()
    for entry in members:
        original = entry.orig_filename
        parts = original.removesuffix("/").split("/")
        if len(parts) > MAX_PATH_DEPTH or any(
            not part or part in {".", ".."} or part.endswith((" ", "."))
            or len(part.encode("utf-8")) > 255
            or any(ord(ch) < 32 or ord(ch) == 127 or ch in '\\:<>|?*"' for ch in part)
            or WINDOWS_RESERVED.match(part)
            for part in parts
        ):
            raise ScanError("The archive contains an unsafe path.")
        key = "/".join(parts).casefold()
        if key in seen:
            raise ScanError("The archive contains duplicate paths.")
        seen.add(key)
        mode = stat.S_IFMT(entry.external_attr >> 16)
        if mode not in (0, stat.S_IFREG, stat.S_IFDIR) or entry.flag_bits & 1:
            raise ScanError("The archive contains unsupported links, special files or encryption.")
        if entry.file_size > max(1, entry.compress_size) * MAX_RATIO:
            raise ScanError("The archive exceeds the allowed compression ratio.")
        if not entry.is_dir() and not IGNORED.intersection(parts):
            yield entry, parts


def extract_archive(payload: bytes, directory: Path):
    if not payload or len(payload) > MAX_ARCHIVE:
        raise ScanError("Provide a ZIP archive of up to 15 MiB.")
    try:
        validate_zip_directory(payload)
        with zipfile.ZipFile(io.BytesIO(payload)) as zipped:
            entries = list(archive_entries(zipped))
            if not entries:
                raise ScanError("No supported files were found in the archive.")
            strip_root = len({parts[0] for _, parts in entries}) == 1 and all(len(parts) > 1 for _, parts in entries)
            extracted = 0
            for entry, parts in entries:
                destination = directory.joinpath(*(parts[1:] if strip_root else parts))
                destination.parent.mkdir(parents=True, exist_ok=True)
                with zipped.open(entry) as source, destination.open("xb") as output:
                    written = 0
                    while chunk := source.read(65536):
                        written += len(chunk)
                        extracted += len(chunk)
                        if written > entry.file_size or extracted > MAX_EXPANDED:
                            raise ScanError("The extracted data exceeded its declared size.")
                        output.write(chunk)
    except (zipfile.BadZipFile, EOFError, NotImplementedError, RuntimeError, OSError, UnicodeError, struct.error, zlib.error) as exc:
        raise ScanError("The ZIP is malformed or contains conflicting paths.") from exc
