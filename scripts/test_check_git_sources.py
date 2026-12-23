"""Black-box checks for check_git_sources.py with small manifests."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("check_git_sources.py")
URL = "https://example.com/org/nitori"
REV, OTHER = "a" * 40, "b" * 40


def dependency(name, url=URL, **keys):
    keys = "".join(f', {key} = "{value}"' for key, value in keys.items())
    return f'{name} = {{ git = "{url}"{keys} }}\n'


def package(name, source=f"git+{URL}?rev={REV}#{REV}"):
    return {"name": name, "source": source}


class CheckGitSources(unittest.TestCase):
    def check(self, *errors, root=dependency("nitori_io", rev=REV), packages=None, verification=""):
        """Run the script, which must report exactly one line that has each of `errors`."""
        packages = [package("nitori_io")] if packages is None else packages
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory, "verification", "sub", "Cargo.toml")
            manifest.parent.mkdir(parents=True)
            manifest.write_text("[dependencies]\n" + verification)
            Path(directory, "Cargo.toml").write_text("[workspace.dependencies]\n" + root)
            result = subprocess.run([sys.executable, "-I", SCRIPT], cwd=directory, text=True, capture_output=True,
                                    input=json.dumps({"packages": packages}))
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.returncode, bool(errors), result.stdout)
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), max(1, len(errors)), result.stdout)
        for line, error in zip(lines, errors):
            self.assertIn(error, line)

    def test_locked(self):
        self.check(packages=[package("nitori_io"), package("nitori_derive"), {"name": "local", "source": None},
                             package("serde", "registry+https://example.com/index")],
                   verification=dependency("nitori_io", rev=REV))

    def test_root_entry_without_revision(self):
        self.check("nitori_io: declared Git dependency has no rev", root=dependency("nitori_io", branch="main"))

    def test_root_entries_that_disagree(self):
        self.check("nitori_call: ", root=dependency("nitori_io", rev=REV) + dependency("nitori_call", rev=OTHER),
                   packages=[package("nitori_io"), package("nitori_call")])

    def test_root_entry_not_in_the_metadata(self):
        self.check("nitori_io: declared Git dependency is not in the metadata", packages=[])

    def test_metadata_with_another_revision(self):
        self.check("nitori_derive: ", packages=[package("nitori_io"),
                                                package("nitori_derive", f"git+{URL}?rev={OTHER}#{OTHER}")])

    def test_metadata_with_another_form_of_the_url(self):
        self.check("nitori_derive: ", packages=[package("nitori_io"),
                                                package("nitori_derive", f"git+{URL}.git?rev={REV}#{REV}")])

    def test_metadata_from_a_repository_with_a_longer_name(self):
        self.check(packages=[package("nitori_io"), package("extra", f"git+{URL}-extra?rev={OTHER}#{OTHER}")])

    def test_verification_with_another_revision(self):
        for url in (URL, f"{URL}/", f"{URL}.git", f"{URL}.git/"):
            with self.subTest(url):
                self.check("nitori_io has revision " + OTHER, verification=dependency("nitori_io", url, rev=OTHER))

    def test_verification_without_revision(self):
        self.check("nitori_io has revision None", verification=dependency("nitori_io"))

    def test_verification_of_an_undeclared_repository(self):
        url = "https://example.com/other/fuzzer"
        self.check(verification=dependency("fuzzer", url, rev=OTHER))
        for keys in ({}, {"branch": "main"}, {"rev": "abc123"}):
            with self.subTest(keys):
                self.check("expected a full commit hash", verification=dependency("fuzzer", url, **keys))


if __name__ == "__main__":
    unittest.main()
