"""Local ZIP input: validate, extract into a private temporary directory, and always clean up.

Archive contents are data. Nothing is executed, links are never created, and every
member is validated before the first byte is written. Limits are enforced on the bytes
actually written, not on the sizes the archive declares.

Project root: when every member sits under one top-level folder (the usual result of
zipping a folder), that folder is the project root (`enclosing-folder`). Otherwise the
archive root is the project root (`root-level`). Finder's `__MACOSX/` metadata is skipped.
"""
import contextlib
import hashlib
import os
import shutil
import stat
import tempfile
import unicodedata
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

MAX_ENTRIES_ENV = "PRISM_ZIP_MAX_ENTRIES"
MAX_FILE_BYTES_ENV = "PRISM_ZIP_MAX_FILE_BYTES"
MAX_TOTAL_BYTES_ENV = "PRISM_ZIP_MAX_TOTAL_BYTES"
DEFAULT_MAX_ENTRIES = 100_000
DEFAULT_MAX_FILE_BYTES = 256 * 1_048_576
DEFAULT_MAX_TOTAL_BYTES = 2 * 1_073_741_824
MAX_LINK_BYTES = 4096
CHUNK = 1_048_576
PREFIX = "prism-zip-"
METADATA_DIRS = ("__MACOSX",)


class ArchiveError(ValueError):
    """The archive was rejected; nothing was scanned and nothing extracted was kept."""


@dataclass
class Snapshot:
    root: Path
    input: dict = field(default_factory=dict)
    executables: set = field(default_factory=set)


def limits():
    def value(name, default):
        raw = os.getenv(name)
        if not raw:
            return default
        try:
            number = int(raw)
        except ValueError:
            raise ArchiveError(f"{name} must be a positive whole number of entries or bytes, not {raw!r}.") from None
        if number <= 0:
            raise ArchiveError(f"{name} must be a positive whole number, not {raw!r}.")
        return number
    return dict(max_entries=value(MAX_ENTRIES_ENV, DEFAULT_MAX_ENTRIES),
                max_file_bytes=value(MAX_FILE_BYTES_ENV, DEFAULT_MAX_FILE_BYTES),
                max_total_bytes=value(MAX_TOTAL_BYTES_ENV, DEFAULT_MAX_TOTAL_BYTES))


def is_archive(path):
    path = Path(path)
    return path.is_file() and (path.suffix.lower() == ".zip" or zipfile.is_zipfile(path))


def _digest(handle):
    digest = hashlib.sha256()
    handle.seek(0)
    for chunk in iter(lambda: handle.read(CHUNK), b""):
        digest.update(chunk)
    return digest.hexdigest()


def _kind(info):
    mode = info.external_attr >> 16
    if stat.S_ISLNK(mode):
        return "link"
    if info.is_dir() and stat.S_IFMT(mode) in (0, stat.S_IFDIR):
        return "dir"
    if mode and stat.S_IFMT(mode) and not stat.S_ISREG(mode):
        return "special"
    return "file"


def _member_path(name):
    """A validated relative POSIX path for a member name, or ArchiveError."""
    if "\x00" in name:
        raise ArchiveError(f"Archive member {name!r} contains a NUL character.")
    if "\\" in name:
        raise ArchiveError(f"Archive member {name!r} uses a backslash; only '/' separated paths are accepted.")
    if name.startswith("/") or (len(name) > 1 and name[1] == ":" and name[0].isalpha()):
        raise ArchiveError(f"Archive member {name!r} is an absolute path.")
    parts = name.rstrip("/").split("/")
    if not name.rstrip("/") or any(p in ("", ".") for p in parts):
        raise ArchiveError(f"Archive member {name!r} has an empty or '.' path component.")
    if ".." in parts:
        raise ArchiveError(f"Archive member {name!r} points outside the archive ('..').")
    return PurePosixPath(*parts)


def _link_target_inside(path, target):
    if not target or "\x00" in target or target.startswith("/") or (len(target) > 1 and target[1] == ":") or "\\" in target:
        return False
    parts = list(path.parent.parts)
    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                return False
            parts.pop()
        else:
            parts.append(part)
    return True


def _plan(archive, limit):
    """Validate every member and decide what to write. Returns (files, dirs, skipped)."""
    infos = archive.infolist()
    if len(infos) > limit["max_entries"]:
        raise ArchiveError(f"The archive has {len(infos):,} entries; the limit is {limit['max_entries']:,} "
                           f"({MAX_ENTRIES_ENV}).")
    files, dirs, skipped = [], set(), []
    seen, folded = {}, {}
    declared = 0
    for info in infos:
        path = _member_path(info.orig_filename)
        if path.parts[0] in METADATA_DIRS:
            skipped.append(dict(path=str(path), reason="macOS archive metadata; not extracted"))
            continue
        if info.flag_bits & 0x1:
            raise ArchiveError(f"Archive member {info.filename!r} is encrypted; encrypted archives are not supported.")
        kind = _kind(info)
        key = str(path)
        if key in seen:
            raise ArchiveError(f"Archive member {key!r} appears more than once.")
        for member in (*path.parents, path):
            canonical = unicodedata.normalize("NFC", str(member)).casefold()
            other = folded.setdefault(canonical, str(member))
            if other != str(member):
                raise ArchiveError(f"Archive paths {other!r} and {str(member)!r} conflict.")
        dirs.update(path.parents)
        seen[key] = kind
        if kind == "special":
            raise ArchiveError(f"Archive member {key!r} is a device, pipe or socket; only files, folders and links "
                               "are accepted.")
        if info.file_size > limit["max_file_bytes"]:
            raise ArchiveError(f"Archive member {key!r} is larger than the {limit['max_file_bytes']:,}-byte per-file "
                               f"limit ({MAX_FILE_BYTES_ENV}).")
        declared += info.file_size
        if declared > limit["max_total_bytes"]:
            raise ArchiveError(f"The archive would expand to more than {limit['max_total_bytes']:,} bytes "
                               f"({MAX_TOTAL_BYTES_ENV}).")
        if kind == "link":
            if info.file_size > MAX_LINK_BYTES:
                raise ArchiveError(f"Archive link {key!r} has an oversized target.")
            target = archive.read(info).decode("utf-8")
            if not _link_target_inside(path, target):
                raise ArchiveError(f"Archive link {key!r} points outside the archive.")
            skipped.append(dict(path=key, target=target, reason="symbolic links are not extracted or followed"))
            continue
        if kind == "dir":
            if info.file_size:
                raise ArchiveError(f"Archive directory {key!r} contains unexpected file data.")
            dirs.add(path)
            continue
        files.append((info, path))
    dirs.discard(PurePosixPath("."))
    file_paths = {path for _, path in files}
    for path in sorted(file_paths):
        if path in dirs:
            raise ArchiveError(f"Archive member {str(path)!r} conflicts: it is both a file and a folder.")
    linked = {s["path"] for s in skipped if "target" in s}
    for key in linked:
        if PurePosixPath(key) in dirs:
            raise ArchiveError(f"Archive member {key!r} conflicts: it is both a link and a folder.")
    if not files:
        raise ArchiveError("The archive contains no files to scan.")
    return files, dirs, skipped


def _write(archive, info, destination, limit, total):
    written = 0
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(destination, flags, 0o600)
    with os.fdopen(fd, "wb") as out, archive.open(info) as source:
        for chunk in iter(lambda: source.read(CHUNK), b""):
            written += len(chunk)
            if written > limit["max_file_bytes"]:
                raise ArchiveError(f"Archive member {info.filename!r} expanded beyond the "
                                   f"{limit['max_file_bytes']:,}-byte per-file limit ({MAX_FILE_BYTES_ENV}).")
            if total + written > limit["max_total_bytes"]:
                raise ArchiveError(f"The archive would expand to more than {limit['max_total_bytes']:,} bytes "
                                   f"({MAX_TOTAL_BYTES_ENV}).")
            out.write(chunk)
    return written


@contextlib.contextmanager
def extract(path):
    """Extract a local ZIP into a private temporary directory; yields a Snapshot and removes it afterwards.

    The directory is removed on success, on error and on interruption (KeyboardInterrupt, Streamlit stop).
    """
    source = Path(path).expanduser().resolve(strict=True)
    limit = limits()
    workspace = Path(tempfile.mkdtemp(prefix=PREFIX))
    try:
        try:
            archive = zipfile.ZipFile(source)
        except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError) as error:
            raise ArchiveError(f"{source} is not a readable ZIP archive: {error}") from error
        with archive:
            handle = archive.fp
            initial = os.fstat(handle.fileno())
            try:
                files, dirs, skipped = _plan(archive, limit)
            except (zipfile.BadZipFile, NotImplementedError, UnicodeError, EOFError, zlib.error) as error:
                raise ArchiveError(f"Cannot read ZIP member metadata: {error}") from error
            top = {p.parts[0] for p in dirs} | {p.parts[0] for _, p in files} | \
                {PurePosixPath(s["path"]).parts[0] for s in skipped if "target" in s}
            enclosing = (len(top) == 1 and not next(iter(top)).startswith(".")
                         and PurePosixPath(next(iter(top))) in dirs)
            for entry in skipped:
                if "target" in entry:
                    target = entry.pop("target")
                    member = PurePosixPath(entry["path"])
                    if enclosing:
                        member = member.relative_to(next(iter(top)))
                    if not _link_target_inside(member, target):
                        raise ArchiveError(f"Archive link {entry['path']!r} points outside the project root.")
            extracted = workspace / "snapshot"
            extracted.mkdir(mode=0o700)
            for directory in sorted(dirs, key=lambda p: len(p.parts)):
                (extracted / directory).mkdir(mode=0o700, exist_ok=True)
            total = 0
            for info, member in files:
                try:
                    total += _write(archive, info, extracted / member, limit, total)
                except (zipfile.BadZipFile, NotImplementedError, EOFError, zlib.error) as error:
                    raise ArchiveError(f"Archive member {info.filename!r} could not be read: {error}") from error
            digest = _digest(handle)
            after = os.fstat(handle.fileno())
            if (initial.st_size, initial.st_ctime_ns) != (after.st_size, after.st_ctime_ns):
                raise ArchiveError("The ZIP changed during extraction. Retry with a stable copy.")
        prefix = next(iter(top)) if enclosing else ""
        root = extracted / prefix if prefix else extracted
        snapshot = Snapshot(root=root, input=dict(
            kind="zip", path=str(source), sha256=digest, bytes=initial.st_size,
            entries=len(files), expanded_bytes=total, layout="enclosing-folder" if enclosing else "root-level",
            root_member=prefix, skipped=[dict(s, path=_relative(s["path"], prefix)) for s in skipped],
            limits=limit))
        snapshot.executables.update(_relative(str(member), prefix) for info, member in files
                                    if info.create_system == 3 and (info.external_attr >> 16) & stat.S_IXUSR)
        yield snapshot
    finally:
        shutil.rmtree(workspace)


def _relative(member, prefix):
    if prefix and member.startswith(prefix + "/"):
        return member[len(prefix) + 1:]
    return member
