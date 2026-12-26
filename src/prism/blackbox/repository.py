"""Repository identity and continuity between two scans, independent of the checkout path.

A rerun may only verify a baseline finding when it scanned the same repository.
Two pieces of evidence are used, both read from disk without running git:

* the checkout folder itself (device, inode and, where the platform records it,
  creation time), so a different folder later created at the same path is not
  mistaken for the original;
* for Git repositories, the baseline commit must be the rerun commit or one of
  its ancestors, read from the repository's object store (loose objects and
  version-2 pack files, SHA-1 only).

Anything that cannot be established is reported as not established.
"""
import hashlib
import os
import re
import struct
import zlib
from pathlib import Path

MAX_COMMITS = 50_000
MAX_OBJECT_BYTES = 16 * 1_048_576
MAX_DELTA_DEPTH = 1_000
MAX_SYMREF_DEPTH = 5
_OBJECT_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_SHA1_HEX = 40
_PACK_TYPES = {1: "commit", 2: "tree", 3: "blob", 4: "tag"}


def checkout_identity(root):
    info = os.stat(root, follow_symlinks=False)
    created = getattr(info, "st_birthtime", None)
    return dict(device=info.st_dev, inode=info.st_ino,
                created=None if created is None else repr(float(created)))


def project_id(checkout):
    text = f"prism.checkout.v1\0{checkout['device']}\0{checkout['inode']}\0{checkout['created']}"
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _git_dir(root):
    git = Path(root) / ".git"
    return git if git.is_dir() and not git.is_symlink() else None


def git_state(root):
    """(state, head, reason): state is `absent` (no Git metadata at or above the folder), `read`, or `unreadable`.

    `unreadable` covers Git metadata PRISM does not follow: a `.git` file (linked worktree or submodule), a
    symlinked `.git`, an unreadable HEAD, and a folder inside another repository's working tree.
    """
    root = Path(root)
    marker = root / ".git"
    if os.path.lexists(marker):
        if _git_dir(root) is None:
            return "unreadable", None, ".git is a file or link (linked worktree, submodule or redirected Git directory)"
        head = git_head(root)
        if head is None:
            return "unreadable", None, "the Git HEAD could not be read"
        return "read", head, None
    for parent in root.parents:
        if os.path.lexists(parent / ".git"):
            return "unreadable", None, f"the folder is inside the Git working tree at {parent}; scan that root instead"
    return "absent", None, None


def _object_id(text):
    return text if _OBJECT_ID.fullmatch(text) else None


def _ref_value(git, ref):
    """Raw contents of one ref (loose file first, then packed-refs), or None."""
    parts = ref.split("/")
    if parts[0] != "refs" or any(p in ("", ".", "..") for p in parts):
        return None
    ref_file = git / ref
    if ref_file.is_file() and not ref_file.is_symlink():
        return ref_file.read_text().strip()
    packed = git / "packed-refs"
    if packed.is_file():
        for line in packed.read_text().splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[1] == ref:
                return fields[0]
    return None


def git_head(root):
    """HEAD commit ID read from .git without running git, or None unless it resolves to a validated object ID.

    Symbolic refs (`ref: refs/...`) are followed up to MAX_SYMREF_DEPTH times; anything else is unreadable.
    """
    git = _git_dir(root)
    if git is None:
        return None
    try:
        value = (git / "HEAD").read_text().strip()
        for _ in range(MAX_SYMREF_DEPTH):
            if not value.startswith("ref: "):
                return _object_id(value)
            value = _ref_value(git, value[5:].strip())
            if value is None:
                return None
    except (OSError, UnicodeError):
        return None
    return None


class _Unreadable(Exception):
    pass


def _inflate(stream, limit=MAX_OBJECT_BYTES):
    """Decompress one zlib stream from a file positioned at its start."""
    inflater, out = zlib.decompressobj(), bytearray()
    while not inflater.eof:
        chunk = stream.read(65536)
        if not chunk:
            raise _Unreadable("truncated object")
        out += inflater.decompress(chunk, limit + 1 - len(out))
        if len(out) > limit:
            raise _Unreadable("object too large")
    return bytes(out)


def _varint(data, pos):
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, pos


def apply_delta(base, delta):
    """Apply a git pack delta (copy and insert instructions) to base."""
    source_size, pos = _varint(delta, 0)
    target_size, pos = _varint(delta, pos)
    if source_size != len(base) or target_size > MAX_OBJECT_BYTES:
        raise _Unreadable("delta does not match its base")
    out = bytearray()
    while pos < len(delta):
        op = delta[pos]
        pos += 1
        if op & 0x80:
            offset = size = 0
            for bit in range(4):
                if op & (1 << bit):
                    offset |= delta[pos] << (8 * bit)
                    pos += 1
            for bit in range(3):
                if op & (1 << (4 + bit)):
                    size |= delta[pos] << (8 * bit)
                    pos += 1
            size = size or 0x10000
            if offset + size > len(base):
                raise _Unreadable("delta copies outside its base")
            out += base[offset:offset + size]
        elif op:
            out += delta[pos:pos + op]
            pos += op
        else:
            raise _Unreadable("invalid delta instruction")
    if len(out) != target_size:
        raise _Unreadable("delta produced the wrong size")
    return bytes(out)


class _Pack:
    def __init__(self, index_path):
        data = index_path.read_bytes()
        if data[:8] != b"\377tOc\0\0\0\2":
            raise _Unreadable("unsupported pack index version")
        self.count = struct.unpack(">I", data[8 + 255 * 4:8 + 256 * 4])[0]
        self.fanout = struct.unpack(">256I", data[8:8 + 1024])
        self.names = 8 + 1024
        self.offsets = self.names + 24 * self.count
        self.large = self.offsets + 4 * self.count
        if len(data) < self.large + 40:
            raise _Unreadable("truncated pack index")
        self.data, self.path = data, index_path.with_suffix(".pack")

    def offset(self, sha):
        first = sha[0]
        low, high = (self.fanout[first - 1] if first else 0), self.fanout[first]
        while low < high:
            middle = (low + high) // 2
            name = self.data[self.names + 20 * middle:self.names + 20 * middle + 20]
            if name == sha:
                value = struct.unpack(">I", self.data[self.offsets + 4 * middle:self.offsets + 4 * middle + 4])[0]
                if value & 0x80000000:
                    at = self.large + 8 * (value & 0x7FFFFFFF)
                    value = struct.unpack(">Q", self.data[at:at + 8])[0]
                return value
            if name < sha:
                low = middle + 1
            else:
                high = middle
        return None


class GitObjects:
    """Read-only access to commit objects of one repository. Never writes or executes anything."""

    def __init__(self, root):
        git = _git_dir(root)
        if git is None:
            raise _Unreadable("no .git directory")
        self.objects = git / "objects"
        self.packs = []
        pack_dir = self.objects / "pack"
        if pack_dir.is_dir():
            for index in sorted(pack_dir.glob("pack-*.idx")):
                self.packs.append(_Pack(index))

    def read(self, sha_hex):
        loose = self.objects / sha_hex[:2] / sha_hex[2:]
        if loose.is_file():
            with open(loose, "rb") as stream:
                raw = _inflate(stream, MAX_OBJECT_BYTES + 64)
            header, _, body = raw.partition(b"\0")
            return header.split(b" ")[0].decode(), body
        sha = bytes.fromhex(sha_hex)
        for pack in self.packs:
            offset = pack.offset(sha)
            if offset is not None:
                return self._from_pack(pack, offset)
        raise _Unreadable(f"object {sha_hex} not found")

    def _from_pack(self, pack, offset):
        deltas = []
        with open(pack.path, "rb") as stream:
            while True:
                if len(deltas) > MAX_DELTA_DEPTH:
                    raise _Unreadable("delta chain too deep")
                stream.seek(offset)
                header = stream.read(32)
                if not header:
                    raise _Unreadable("truncated pack")
                kind, pos = (header[0] >> 4) & 7, 1
                while header[pos - 1] & 0x80:
                    pos += 1
                if kind == 6:
                    byte = header[pos]
                    pos += 1
                    distance = byte & 0x7F
                    while byte & 0x80:
                        byte = header[pos]
                        pos += 1
                        distance = ((distance + 1) << 7) | (byte & 0x7F)
                    stream.seek(offset + pos)
                    deltas.append(_inflate(stream))
                    offset -= distance
                    continue
                if kind == 7:
                    base_sha = header[pos:pos + 20].hex()
                    stream.seek(offset + pos + 20)
                    deltas.append(_inflate(stream))
                    kind_name, body = self.read(base_sha)
                    break
                if kind not in _PACK_TYPES:
                    raise _Unreadable("unknown pack object type")
                stream.seek(offset + pos)
                kind_name, body = _PACK_TYPES[kind], _inflate(stream)
                break
        for delta in reversed(deltas):
            body = apply_delta(body, delta)
        return kind_name, body

    def parents(self, sha_hex):
        kind, body = self.read(sha_hex)
        if kind != "commit":
            raise _Unreadable(f"{sha_hex} is not a commit")
        parents = []
        for line in body.split(b"\n"):
            if not line:
                break
            if line.startswith(b"parent "):
                parents.append(line[7:].decode("ascii").strip())
        return parents


def is_ancestor(root, ancestor, descendant, limit=MAX_COMMITS):
    """True or False when the history answers it; None when it cannot be read completely."""
    if ancestor == descendant:
        return True
    if len(ancestor) != _SHA1_HEX or len(descendant) != _SHA1_HEX:
        return None
    try:
        objects = GitObjects(root)
        seen, frontier = {descendant}, [descendant]
        while frontier:
            if len(seen) > limit:
                return None
            for parent in objects.parents(frontier.pop()):
                if parent == ancestor:
                    return True
                if parent not in seen:
                    seen.add(parent)
                    frontier.append(parent)
    except (_Unreadable, OSError, ValueError, IndexError, UnicodeError, zlib.error, struct.error):
        return None
    return False


def _archive_continuity(base_project, current_project, current_root):
    base_input, current_input = base_project.get("input") or {}, current_project.get("input") or {}
    if base_input.get("kind") != current_input.get("kind"):
        return False, (f"the baseline scanned a {base_input.get('kind') or 'folder'} and the rerun scanned a "
                       f"{current_input.get('kind') or 'folder'}; scan the same kind of input to compare")
    if base_input.get("path") != current_input.get("path"):
        return False, "the rerun scanned a different archive path from the baseline's"
    base_revision, revision = base_project.get("revision") or {}, current_project.get("revision") or {}
    states = (base_revision.get("git_state"), revision.get("git_state"))
    if "unreadable" in states:
        return False, "an archive holds Git metadata PRISM cannot read, so its history cannot be compared"
    if states == ("absent", "absent"):
        if base_input.get("sha256") and base_input["sha256"] == current_input.get("sha256"):
            return True, "identical archive bytes at the recorded path"
        return False, "the ZIP changed and contains no Git history to establish continuity; take a new baseline"
    if states[0] != states[1]:
        return False, "Git history was added to or removed from the archive between the runs"
    base_head, head = base_revision.get("git"), revision.get("git")
    if not (isinstance(base_head, str) and _object_id(base_head) and isinstance(head, str) and _object_id(head)):
        return False, "a recorded Git revision is not a validated commit ID; take a new baseline"
    if base_head == head:
        return True, "same archive path and commit"
    if current_root is None:
        return False, "the rerun's extracted archive is no longer available to read its Git history"
    answer = is_ancestor(current_root, base_head, head)
    if answer:
        return True, "same archive path; the baseline commit is in the history of the rerun commit"
    if answer is False:
        return False, "the baseline commit is not in the history of the archive's commit"
    return False, "the Git history in the archive could not be read completely"


def continuity(base_project, current_project, current_root=None):
    """Whether the rerun scanned the same repository as the baseline: (established, reason).

    `current_root` is the folder actually scanned by the rerun (the extracted snapshot for an archive).
    """
    if "zip" in ((base_project.get("input") or {}).get("kind"), (current_project.get("input") or {}).get("kind")):
        return _archive_continuity(base_project, current_project, current_root)
    base_checkout, checkout = base_project.get("checkout"), current_project.get("checkout")
    if not base_checkout or not checkout:
        return False, "the baseline was saved without a repository identity; take a new baseline"
    if base_checkout != checkout:
        return False, ("the folder scanned by the rerun is a different checkout from the baseline's "
                       "(it was replaced, recreated or is another copy)")
    base_revision, revision = base_project.get("revision") or {}, current_project.get("revision") or {}
    base_state, state = base_revision.get("git_state"), revision.get("git_state")
    if base_state is None or state is None:
        return False, "the baseline was saved without its Git state; take a new baseline"
    for label, value, detail in (("baseline", base_state, base_revision), ("rerun", state, revision)):
        if value == "unreadable":
            return False, (f"the {label} checkout has Git metadata PRISM cannot read "
                           f"({detail.get('git_reason') or 'unreadable'}), so its history cannot be compared")
    base_head, head = base_revision.get("git"), revision.get("git")
    if base_state == "absent" and state == "absent":
        return True, "same checkout folder; no Git metadata at or above it"
    if base_state != state:
        return False, "Git history was added or removed between the runs"
    if not (isinstance(base_head, str) and _object_id(base_head) and isinstance(head, str) and _object_id(head)):
        return False, "a recorded Git revision is not a validated commit ID; take a new baseline"
    if base_head == head:
        return True, "same checkout folder and commit"
    root = current_project.get("root")
    try:
        same_folder = bool(root) and checkout_identity(root) == checkout
    except OSError:
        same_folder = False
    if not same_folder:
        return False, "the rerun's checkout is no longer available to read its Git history"
    answer = is_ancestor(root, base_head, head)
    if answer:
        return True, "the baseline commit is in the history of the rerun commit"
    if answer is False:
        return False, "the baseline commit is not in the history of the rerun commit (unrelated or rewritten history)"
    return False, "the Git history between the two commits could not be read completely"
