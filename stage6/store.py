"""Content-addressed, create-only local JSON snapshots. No device I/O.

Use a trusted local directory, not one writable by an adversary. Validation
detects accidental corruption; a hash is neither a signature nor an ACL.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

MAX_BYTES = 8192
_NAME = re.compile(r"[0-9a-f]{64}\.json")


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _tree(value, depth=0):
    _require(depth <= 24, "excessive payload depth")
    if type(value) is dict:
        for k, item in value.items():
            _require(type(k) is str, "expected string key")
            _tree(item, depth + 1)
    else:
        _require(type(value) in (str, int), "expected dict, str or int")


def _encode(value):
    _require(type(value) is dict and value, "expected nonempty object")
    _tree(value)
    body = json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8") + b"\n"
    _require(len(body) <= MAX_BYTES, "oversized payload")
    return body


def _unique(items):
    result = dict(items)
    _require(len(result) == len(items), "duplicate JSON key")
    return result


def _verified(body, verify):
    try:
        value = json.loads(body.decode("utf-8"), object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError("excessive payload depth") from exc
    _require(_encode(value) == body, "noncanonical snapshot")
    _require(verify(value) is not False, "verification rejected")
    _require(_encode(value) == body, "verifier mutated snapshot")
    return value


def _ordinary(info, predicate):
    _require(predicate(info.st_mode) and not (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ), "expected ordinary local path")


def _directory(folder, create):
    p = Path(folder)
    _require(".." not in p.parts and not str(p).startswith(("//", "\\")),
             "unsafe directory")
    if os.name == "nt":
        _require(not p.drive or p.is_absolute(), "drive-relative directory")
    root = p.absolute()
    _require(not root.drive.startswith("\\"), "UNC/device paths unsupported")
    components = root.parts[1:]
    for part in components:
        _require(":" not in part and "\\" not in part and
                 part.rstrip(" .") == part and not Path(part).is_reserved(),
                 "unsafe directory component")
    current = Path(root.anchor)
    for part in components:
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if not create:
                raise
            current.mkdir(mode=0o700, exist_ok=True)
            info = current.lstat()
        _ordinary(info, stat.S_ISDIR)
    return root


def _read(path):
    before = path.lstat()
    _ordinary(before, stat.S_ISREG)
    _require(0 < before.st_size <= MAX_BYTES, "invalid snapshot size")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as f:
        opened = os.fstat(f.fileno())
        _ordinary(opened, stat.S_ISREG)
        _require(os.path.samestat(before, opened), "snapshot changed during open")
        body = f.read(MAX_BYTES + 1)
    _require(len(body) == before.st_size and os.path.samestat(before, path.lstat()),
             "snapshot changed during read")
    return body


def _name(body):
    return hashlib.sha256(body).hexdigest() + ".json"


def load(path: Path, verify) -> dict:
    path = Path(path)
    _require(_NAME.fullmatch(path.name), "expected SHA-256 snapshot name")
    file = _directory(path.parent, create=False) / path.name
    body = _read(file)
    _require(_name(body) == file.name, "snapshot digest mismatch")
    return _verified(body, verify)


def _commit(temp, target):
    # Both operations fail if the destination is already occupied.
    # os.rename would overwrite an existing file on POSIX.
    if os.name == "nt":
        os.rename(temp, target)
    else:
        os.link(temp, target)


def publish(folder: Path, payload: dict, verify) -> Path:
    body = _encode(payload)
    _verified(body, verify)
    directory = _directory(folder, create=True)
    target = directory / _name(body)
    fd, name = tempfile.mkstemp(prefix=".staged-", suffix=".tmp", dir=directory)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        _require(_read(temp) == body, "staging readback mismatch")
        try:
            _commit(temp, target)
            if os.name == "nt":
                temp = None
        except FileExistsError:
            pass  # A concurrent publisher may have committed identical bytes.
        _require(_read(target) == body, "conflicting snapshot")
        return target
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
