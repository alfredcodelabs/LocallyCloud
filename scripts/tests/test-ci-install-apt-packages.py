#!/usr/bin/env python3
"""Exercise CI dependency installation without changing the host APT state."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


INSTALLER = Path(__file__).resolve().parents[1] / "ci-install-apt-packages.sh"

APT = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

log = Path('apt.jsonl')
previous = log.read_text().splitlines() if log.exists() else []
with log.open('a') as output:
    print(json.dumps({'args': sys.argv[1:], 'frontend': os.environ.get('DEBIAN_FRONTEND')}),
          file=output)
statuses = json.loads(Path('statuses.json').read_text())
sys.exit(statuses[len(previous)] if len(previous) < len(statuses) else 99)
"""


class CiAptTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        tools = self.directory / "bin"
        tools.mkdir()
        self.environment = {**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"}
        for name, body in {
            "apt-get": APT,
            "sudo": (
                '#!/bin/sh\n[ "$1" = -n ] || exit 98\n'
                'printf "%s\\n" "$1" >> elevations\nshift\nexec "$@"\n'
            ),
            "timeout": (
                '#!/bin/sh\nprintf "%s %s\\n" "$1" "$2" >> deadlines\n'
                'shift 2\nexec "$@"\n'
            ),
            "sleep": '#!/bin/sh\nprintf "%s\\n" "$1" >> backoff\n',
        }.items():
            executable = tools / name
            executable.write_text(body)
            executable.chmod(0o755)

    def install(self, *statuses):
        (self.directory / "statuses.json").write_text(json.dumps(statuses))
        result = subprocess.run(
            ["bash", str(INSTALLER), "libclang-dev", "pkg-config"],
            cwd=self.directory, env=self.environment, capture_output=True, text=True, timeout=10,
        )
        self.calls = [json.loads(line)
                      for line in (self.directory / "apt.jsonl").read_text().splitlines()]
        self.operations = [next(arg for arg in call["args"] if arg in {"update", "install"})
                           for call in self.calls]
        self.assertEqual((self.directory / "deadlines").read_text().splitlines(),
                         ["--kill-after=10s 120s"] * len(self.calls))
        return result

    def test_success_uses_strict_update_and_preserves_install_arguments(self):
        self.assertEqual(self.install(0, 0).returncode, 0)
        self.assertEqual(self.operations, ["update", "install"])
        self.assertFalse((self.directory / "backoff").exists())
        self.assertIn("--error-on=any", self.calls[0]["args"])
        self.assertEqual(self.calls[1]["args"][-4:],
                         ["-y", "--no-install-recommends", "libclang-dev", "pkg-config"])
        for call in self.calls:
            self.assertEqual(call["frontend"], "noninteractive")
            for option in ("Acquire::Retries=1", "Acquire::http::Timeout=20",
                           "Acquire::https::Timeout=20"):
                self.assertIn(option, call["args"])
        elevations = self.directory / "elevations"
        if os.geteuid() == 0:
            self.assertFalse(elevations.exists())
        else:
            self.assertEqual(elevations.read_text().splitlines(), ["-n", "-n"])

    def test_failed_index_update_never_installs_from_that_index(self):
        result = self.install(100, 0, 0)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.operations, ["update", "update", "install"])
        self.assertIn("APT update failed (exit 100, attempt 1/3)", result.stderr)

    def test_failed_install_refreshes_the_index_before_retrying(self):
        result = self.install(0, 100, 0, 0)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(self.operations, ["update", "install", "update", "install"])
        self.assertIn("APT install failed (exit 100, attempt 1/3)", result.stderr)

    def test_permanent_install_failure_is_bounded_and_remains_fatal(self):
        result = self.install(0, 100, 0, 100, 0, 100)
        self.assertEqual(result.returncode, 100)
        self.assertEqual(self.operations, ["update", "install"] * 3)
        self.assertEqual((self.directory / "backoff").read_text().splitlines(), ["5", "10"])
        self.assertIn("APT install failed (exit 100, attempt 3/3)", result.stderr)

    def test_repeated_timeouts_stop_without_installing(self):
        result = self.install(124, 124, 124)
        self.assertEqual(result.returncode, 124)
        self.assertEqual(self.operations, ["update"] * 3)
        self.assertIn("APT update failed (exit 124, attempt 3/3)", result.stderr)


if __name__ == "__main__":
    unittest.main()
