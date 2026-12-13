import io
import re
import stat
import zipfile
from pathlib import Path

from .config import MAX_ARCHIVE

MAX_FILES = 4000
MAX_EXPANDED = 60 * 1024 * 1024
MAX_RATIO = 200
IGNORED = {".git", ".venv", "venv", "node_modules", "__pycache__", ".next", "vendor", "dist", "build", "__MACOSX"}
WINDOWS_RESERVED = re.compile(r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", re.I)


class ScanError(ValueError):
    pass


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
        if any(
            not part or part in {".", ".."} or part.endswith((" ", "."))
            or any(ord(ch) < 32 or ch in '\\:<>|?*"' for ch in part)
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
    except (zipfile.BadZipFile, EOFError, NotImplementedError, RuntimeError, OSError) as exc:
        raise ScanError("The ZIP is malformed or contains conflicting paths.") from exc
