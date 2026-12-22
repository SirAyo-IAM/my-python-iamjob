"""Local consent and narrow Google API transport."""

import base64
import json
import os
from email.message import EmailMessage
from pathlib import Path

from bs4 import BeautifulSoup
from google.auth.transport.requests import AuthorizedSession
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow

from engine import connect

SCOPES = [
    "https://www.googleapis.com/auth/gmail.send",
    "https://www.googleapis.com/auth/drive.appdata",
]
DRIVE = "https://www.googleapis.com/drive/v3/files/"
UPLOAD = "https://www.googleapis.com/upload/drive/v3/files"
SEND = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"


def ok(resp):
    if not resp.ok:
        raise RuntimeError("Google API status " + str(resp.status_code))
    return resp


class Google:
    def __init__(self, config):
        self.config = config
        credentials = Credentials.from_authorized_user_info(config["auth"], SCOPES)
        self.http = AuthorizedSession(credentials, max_refresh_attempts=0)

    def pull(self, path):
        data = ok(
            self.http.get(
                DRIVE + self.config["id"], params={"alt": "media"}, timeout=60
            )
        ).content
        if not data.startswith(b"SQLite format 3"):
            raise ValueError("Invalid remote database")
        path.write_bytes(data)
        db = connect(path)
        if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise RuntimeError("Integrity failure")
        if not db.execute("SELECT 1 FROM runs").fetchone():
            raise RuntimeError("Missing baseline")
        db.close()

    def push(self, path):
        ok(
            self.http.patch(
                UPLOAD + "/" + self.config["id"],
                params={"uploadType": "media"},
                data=path.read_bytes(),
                headers={"Content-Type": "application/octet-stream"},
                timeout=60,
            )
        )

    def send(self, subject, content):
        msg = EmailMessage()
        msg["To"] = self.config["recipient"]
        msg["Subject"] = subject
        soup = BeautifulSoup(content, "html.parser")
        for a in soup.find_all("a"):
            a.string = a.get("href", "")
        msg.set_content(soup.get_text("\n", strip=True))
        msg.add_alternative(content, subtype="html")
        raw = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
        response = ok(self.http.post(SEND, json={"raw": raw}, timeout=45)).json()
        if not response.get("id"):
            raise RuntimeError("Missing Gmail receipt")
        return response["id"]


def setup():
    root = Path("state")
    target = root / "secret.json"
    if target.exists():
        raise RuntimeError("Existing setup. Do not overwrite the remote history.")
    dbpath = root / "jobs.sqlite"
    if not dbpath.exists():
        raise RuntimeError("Run the initial search first")
    db = connect(dbpath)
    last = db.execute("select stats from runs order by at desc limit 1").fetchone()
    if not last or json.loads(last[0])["failed"]:
        raise RuntimeError("Clean initial search required")
    db.close()
    flow = InstalledAppFlow.from_client_secrets_file(root / "client.json", SCOPES)
    creds = flow.run_local_server(port=0, access_type="offline", prompt="consent")
    if not creds.refresh_token:
        raise RuntimeError("Refresh token missing")
    auth = json.loads(creds.to_json(strip=["token", "expiry"]))
    recipient = input("Your own Gmail address for test and reports: ").strip()
    if not recipient or "@" not in recipient or any(c in recipient for c in ",; \r\n"):
        raise ValueError("One address required")
    conf = dict(
        auth=auth,
        recipient=recipient,
        profile=json.loads((root / "profile.json").read_text()),
    )
    api = Google(conf)
    conf["id"] = ok(
        api.http.post(
            DRIVE.rstrip("/"),
            json={"name": "job-history.sqlite", "parents": ["appDataFolder"]},
            timeout=45,
        )
    ).json()["id"]
    with target.open("x") as f:
        os.chmod(target, 0o600)
        json.dump(conf, f)
    api.push(dbpath)
    copy = root / "verify.sqlite"
    api.pull(copy)
    if copy.read_bytes() != dbpath.read_bytes():
        raise RuntimeError("Drive round-trip mismatch")
    copy.unlink()
    api.send(
        "IAM job intelligence – delivery test",
        "<h2>Delivery test</h2><p>Gmail accepted this test if you can see it in your inbox. No job was marked as sent.</p>",
    )
    print("Gmail accepted the test. Confirm receipt in your inbox before activating.")


if __name__ == "__main__":
    setup()
