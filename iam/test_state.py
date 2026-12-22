import secrets
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.fernet import InvalidToken

from engine import connect
from main import deliver, ready
from persistence import BRANCH, History


def git(*args):
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout.strip()


class HistoryTests(unittest.TestCase):
    def test_runner_restart(self):
        with tempfile.TemporaryDirectory() as d:
            origin = Path(d) / "server.git"
            first = Path(d) / "one"
            second = Path(d) / "two"
            git("init", "--bare", "-b", BRANCH, origin)
            git("clone", origin, first)
            git(
                "-C",
                first,
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "--allow-empty",
                "-m",
                "initial",
            )
            git("-C", first, "push", "origin", "HEAD")
            key = secrets.token_hex(32)
            h = History(first, key)
            with patch("persistence.BASE", h.git("rev-parse", "HEAD")):
                h.initialise(
                    dict(
                        sent=[("test:tenant:1", "example", "2026-01-01")],
                        reported="2026-01-02",
                    )
                )
            db = h.restore()
            api = Mock()
            api.send.return_value = "test-receipt"
            row = dict(
                Title="Test",
                Employer="Example",
                URL="https://example.invalid",
                Match=60,
            )
            deliver(
                api, db, "2026-01-03", {"failed": 0}, {"test:tenant:1": row}, h.save
            )
            git("clone", origin, second)
            restored = History(second, key).restore()
            self.assertFalse(ready(restored, "2026-01-03"))
            self.assertEqual(
                restored.execute("select sent from jobs").fetchone()[0], "2026-01-03"
            )
            self.assertNotIn(b"test-receipt", (second / "history.enc").read_bytes())
            with self.assertRaises(InvalidToken):
                History(second, secrets.token_hex(32)).restore()

    def test_failed_reservation(self):
        api = Mock()
        row = dict(
            Title="Test", Employer="Example", URL="https://example.invalid", Match=60
        )
        with self.assertRaises(OSError):
            deliver(
                api,
                connect(":memory:"),
                "day",
                {"failed": 0},
                {"id": row},
                Mock(side_effect=OSError),
            )
        api.send.assert_not_called()

    def test_empty(self):
        api = Mock()
        deliver(api, connect(":memory:"), "day", {"failed": 0}, {})
        api.send.assert_not_called()
