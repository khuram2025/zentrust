"""The release check for the migrations inside a controller package."""
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("check_migrations", ROOT / "packaging/deb/check-migrations.py")
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)


def program(*migrations):
    """A program that holds the checksums of these migrations."""
    return b"\x7fELF" + b"code".join(hashlib.sha384(m).digest() for m in migrations)


def package(binary):
    """A Debian package with `binary` as its controller."""
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w:xz") as t:
        info = tarfile.TarInfo("./usr/bin/zt-controller")
        info.size = len(binary)
        t.addfile(info, io.BytesIO(binary))
    out = b"!<arch>\n"
    for name, body in (("debian-binary", b"2.0\n"), ("control.tar.xz", b"odd"), ("data.tar.xz", tar.getvalue())):
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{100644:<8}{len(body):<10}`\n".encode() + body + b"\n" * (len(body) % 2)
    return out


class Migrations(unittest.TestCase):
    ONE, TWO, THREE = b"CREATE TABLE a ();\n", b"CREATE TABLE b ();\n", b"CREATE TABLE c ();\n"

    def setUp(self):
        self.known = {"0001": C.digest(self.ONE), "0002": C.digest(self.TWO)}
        self.sources = {"0001": self.ONE, "0002": self.TWO, "0003": self.THREE}
        self.good = program(self.ONE, self.TWO, self.THREE)

    def check(self, new=None, sources=None, old=()):
        return C.check(new or self.good, sources or self.sources, self.known, old)

    def test_released_and_new_ones(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.check(old=[("old", program(self.ONE)), ("last", program(self.ONE, self.TWO))]), [])

    def test_one_line_ending_is_refused(self):
        crlf = self.TWO.replace(b"\n", b"\r\n")
        wrong = self.check(program(self.ONE, crlf, self.THREE))
        self.assertEqual(len(wrong), 1)
        self.assertIn("0002 in this package is not what was released", wrong[0])
        # also when the source it was built from has the same mistake
        wrong = self.check(program(self.ONE, crlf, self.THREE), dict(self.sources, **{"0002": crlf}))
        self.assertEqual(len(wrong), 2)

    def test_a_missing_one_is_refused(self):
        self.assertIn("0003 in this package", self.check(program(self.ONE, self.TWO))[0])
        self.assertIn("no longer in the source", self.check(sources={"0001": self.ONE, "0003": self.THREE})[0])

    def test_appliances_with_other_migrations_are_named(self):
        old = program(self.ONE.replace(b"\n", b"\r\n"), self.TWO)
        self.assertIn("0001 in 0.0.37 is not the one on the list", self.check(old=[("0.0.37", old)])[0])
        self.assertIn("--record", self.check(old=[("newer", self.good)])[0])

    def test_reads_a_package(self):
        with tempfile.TemporaryDirectory() as temp:
            deb = Path(temp) / "c.deb"
            deb.write_bytes(package(self.good))
            self.assertEqual(C.program(deb), self.good)
            deb.write_bytes(b"PK")
            with self.assertRaises(C.Problem):
                C.program(deb)

    def test_the_source_tree_holds_what_was_released(self):
        """Also catches a checkout that changes line endings, before a build."""
        known, sources = C.released(), C.tree()
        for version, checksum in known.items():
            self.assertEqual(C.digest(sources[version]), checksum, version)
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()) as said:
            deb = Path(temp) / "c.deb"
            deb.write_bytes(package(program(*sources.values())))
            newest = str(int(max(sources)))
            self.assertEqual(C.main([str(deb), "--schema", newest]), 0)
            self.assertIn(f"database version {newest}", said.getvalue())
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(C.main([str(deb), "--schema", "1"]), 1)

    def test_recording_a_release(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "list"
            path.write_text("# kept\n", encoding="ascii")
            C.write(C.record(self.good, self.sources, self.known), path)
            self.assertTrue(path.read_bytes().startswith(b"# kept\n0001 "))
            self.assertEqual(C.released(path), {**self.known, "0003": C.digest(self.THREE)})


if __name__ == "__main__":
    unittest.main()
