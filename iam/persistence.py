"""Only authenticated ciphertext is tracked on the state branch."""

import base64
import sqlite3
import subprocess
from pathlib import Path

from cryptography.fernet import Fernet

from engine import connect

BRANCH = "iam-encrypted-state"
BASE = "30260c1cd85507eeb5f5b5bccc54c54b04d62b5d"


class History:
    def __init__(self, root, key):
        self.root = Path(root)
        self.file = self.root / "history.enc"
        self.cipher = Fernet(base64.urlsafe_b64encode(bytes.fromhex(key)))

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.root), *args],
            check=True,
            capture_output=True,
            text=True,
            timeout=90,
        ).stdout.strip()

    def restore(self):
        db = sqlite3.connect(":memory:")
        db.deserialize(self.cipher.decrypt(self.file.read_bytes()))
        if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise RuntimeError("Corrupt history")
        for table in ("jobs", "delivery", "runs", "checks"):
            db.execute(f"SELECT 1 FROM {table} LIMIT 1")
        return db

    def save(self, db):
        db.commit()
        self.file.write_bytes(self.cipher.encrypt(db.serialize()))
        self.restore().close()
        self.git("add", "--", "history.enc")
        self.git(
            "-c",
            "user.name=github-actions[bot]",
            "-c",
            "user.email=41898282+github-actions[bot]@users.noreply.github.com",
            "commit",
            "-m",
            "Checkpoint encrypted UK job history",
            "--",
            "history.enc",
        )
        self.git("push", "origin", "HEAD:refs/heads/" + BRANCH)

    def initialise(self, config):
        if self.file.exists():
            self.restore().close()
            return
        if self.git("rev-parse", "HEAD") != BASE:
            raise RuntimeError("Unexpected empty history")
        db = connect(":memory:")
        for ident, fp, date in config["sent"]:
            board = ident.rsplit(":", 1)[0]
            db.execute(
                "INSERT INTO jobs VALUES(?,?,?,?,?,'excluded',?,?,?)",
                (
                    ident,
                    board,
                    fp,
                    config["reported"],
                    config["reported"],
                    date,
                    config["reported"],
                    "{}",
                ),
            )
        self.save(db)
        db.close()
