"""Standalone, isolated failure and concurrency tests for store.py."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import store

HERE = Path(__file__).resolve().parent
BASE = {"model": "demo", "fields": {"a": 1, "b": 2}, "name": "试验"}
NEXT = {**BASE, "fields": {"a": 3, "b": 4}}


def verify(p):
    if p.get("model") != "demo" or set(p.get("fields", {})) != {"a", "b"}:
        raise ValueError("incomplete or wrong model")


def worker(mode, folder):
    if mode == "crash":
        def interrupted(temp, target):
            print(temp.name, flush=True)
            os._exit(19)
        store._commit = interrupted
    else:
        original = store._commit

        def wait_for_parent(temp, target):
            print("ready", flush=True)
            if sys.stdin.readline() != "commit\n":
                raise RuntimeError("barrier")
            original(temp, target)
        store._commit = wait_for_parent
    print(store.publish(folder, NEXT, verify).name, flush=True)


def child(mode, folder):
    return subprocess.Popen(
        [sys.executable, "-E", "-B", "-X", "utf8", str(Path(__file__).resolve()),
         mode, str(folder)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, encoding="utf-8")


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="isolated-", dir=HERE))
        self.addCleanup(self.root.rmdir)

    def track(self, name):
        p = self.root / name
        self.addCleanup(p.unlink, missing_ok=True)
        return p

    def valid(self):
        file = store.publish(self.root, BASE, verify)
        self.track(file.name)
        self.assertEqual(store.load(file, verify), BASE)
        return file

    def test_canonical_idempotence(self):
        file = self.valid()
        before = file.stat()
        self.assertEqual(file.stem, sha256(file.read_bytes()).hexdigest())
        self.assertEqual(store.publish(self.root, dict(reversed(list(BASE.items()))),
                                       verify), file)
        self.assertTrue(os.path.samestat(before, file.stat()))
        self.assertEqual(file.stat().st_mtime_ns, before.st_mtime_ns)

    def test_types_and_size(self):
        for bad in [True, None, 3.0, [], {1: "key"}, "a" * store.MAX_BYTES]:
            with self.subTest(item=type(bad)):
                with self.assertRaises(ValueError):
                    store.publish(self.root, {**BASE, "bad": bad}, verify)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_reader_ambiguity(self):
        for raw in [b"", b"{}", b'{"a":1,"a":1}\n', b'{"a":false}\n',
                    b'{"a":1} ', b"0" * 8193, b'{"a":1', b"[" * 1500]:
            f = self.track(sha256(raw).hexdigest() + ".json")
            f.write_bytes(raw)
            with self.assertRaises(ValueError):
                store.load(f, lambda p: None)

    def test_cross_model_and_mutation(self):
        def mutate(p):
            p["fields"]["a"] += 1
        before = self.valid()
        for check in [mutate, lambda p: False]:
            with self.assertRaises(ValueError):
                store.publish(self.root, BASE, check)
            with self.assertRaises(ValueError):
                store.load(before, check)
        self.assertEqual(BASE["fields"]["a"], 1)
        other = store.publish(self.root, {**BASE, "model": "other"}, lambda p: None)
        self.track(other.name)
        with self.assertRaisesRegex(ValueError, "wrong model"):
            store.load(other, verify)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            store.publish(self.root, {**BASE, "fields": {"a": 1}}, verify)
        self.assertEqual(store.load(before, verify), BASE)

    def test_corrupt_target_not_overwritten(self):
        file = self.valid()
        file.write_bytes(b"truncated")
        with self.assertRaisesRegex(ValueError, "digest"):
            store.load(file, verify)
        with self.assertRaisesRegex(ValueError, "conflicting"):
            store.publish(self.root, BASE, verify)
        self.assertEqual(file.read_bytes(), b"truncated")

    def test_name_and_parent(self):
        file = self.valid()
        for name in ["alias.json", "f" * 64 + ".json", ".staged-control.tmp"]:
            alias = self.track(name)
            alias.write_bytes(file.read_bytes())
            with self.assertRaises(ValueError):
                store.load(alias, verify)
        wrong = self.root / ".." / self.root.name
        with self.assertRaises(ValueError):
            store.load(wrong / file.name, verify)
        with self.assertRaises(ValueError):
            store.publish(wrong, BASE, verify)
        nonfile = self.root / ("0" * 64 + ".json")
        nonfile.mkdir()
        self.addCleanup(nonfile.rmdir)
        with self.assertRaises(ValueError):
            store.load(nonfile, verify)

    def test_reparse_parent(self):
        nested = self.root / "nested"
        nested.mkdir()
        self.addCleanup(nested.rmdir)
        alias = self.root / "alias"
        try:
            alias.symlink_to(nested, target_is_directory=True)
        except OSError as exc:
            self.skipTest("no directory symlink capability: " + str(exc))
        self.addCleanup(alias.unlink)
        with self.assertRaises(ValueError):
            store.publish(alias, BASE, verify)
        self.assertFalse(list(nested.iterdir()))

    def test_partial_write_and_lost_commit_ack(self):
        old = self.valid()
        with patch.object(store.os, "fsync", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(OSError, "disk full"):
                store.publish(self.root, NEXT, verify)
        self.assertEqual(list(self.root.iterdir()), [old])
        real_commit = store._commit

        def fail_after_commit(temp, target):
            real_commit(temp, target)
            self.track(target.name)
            raise OSError("interruption after rename")
        with patch.object(store, "_commit", fail_after_commit):
            with self.assertRaisesRegex(OSError, "interruption"):
                store.publish(self.root, NEXT, verify)
        actual = store.publish(self.root, NEXT, verify)
        self.assertEqual(store.load(actual, verify), NEXT)
        self.assertEqual(store.load(old, verify), BASE)

    def test_process_stopped_before_commit(self):
        old = self.valid()
        with child("crash", self.root) as p:
            out, err = p.communicate(timeout=20)
            self.assertEqual(p.returncode, 19, err)
            name = out.strip()
            self.assertRegex(name, r"^\.staged-[a-z0-9_]+\.tmp$")
            orphan = self.track(name)
            with self.assertRaises(ValueError):
                store.load(orphan, verify)
        self.assertEqual(store.load(old, verify), BASE)
        self.assertEqual(len(list(self.root.iterdir())), 2)

    def test_four_concurrent_processes(self):
        old = self.valid()
        workers = [child("race", self.root) for _ in range(4)]
        try:
            ready = [p.stdout.readline().strip() for p in workers]
            self.assertEqual(ready, ["ready"] * 4)
            for p in workers:
                p.stdin.write("commit\n")
                p.stdin.flush()
            names = set()
            for p in workers:
                out, err = p.communicate(timeout=20)
                self.assertEqual(p.returncode, 0, err)
                self.assertRegex(out.strip(), r"^[0-9a-f]{64}\.json$")
                names.add(self.track(out.strip()))
            self.assertEqual(len(names), 1)
            self.assertEqual(store.load(names.pop(), verify), NEXT)
            self.assertEqual(store.load(old, verify), BASE)
            self.assertEqual(len(list(self.root.iterdir())), 2)
        finally:
            for p in workers:
                if p.poll() is None:
                    p.kill()
                p.wait()
                for stream in (p.stdin, p.stdout, p.stderr):
                    stream.close()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in ("crash", "race"):
        worker(sys.argv[1], Path(sys.argv[2]))
    else:
        unittest.main(verbosity=2)
