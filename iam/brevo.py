"""Brevo transactional sender."""

import re

import requests

BREVO_ENDPOINT = "https://api.brevo.com/v3/smtp/email"
SENDERS = "https://api.brevo.com/v3/senders"
NAME = "UK IAM Job Hunter"


class DeliveryError(RuntimeError):
    pass


def address(value):
    value = value.strip()
    if not re.fullmatch(r"[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+", value):
        raise DeliveryError("Enter one valid email address.")
    return value


class Brevo:
    def __init__(self, api_key, sender, recipient):
        if not api_key or any(c.isspace() for c in api_key):
            raise DeliveryError("Missing or malformed API key.")
        self.sender = address(sender)
        self.recipient = address(recipient)
        self.headers = {
            "accept": "application/json",
            "api-key": api_key,
            "content-type": "application/json",
        }

    def verify_sender(self):
        response = requests.get(
            SENDERS, headers=self.headers, timeout=(8, 30), allow_redirects=False
        )
        if response.status_code != 200:
            raise DeliveryError(
                f"Brevo sender check returned HTTP {response.status_code}."
            )
        if not any(
            s.get("active") is True
            and s.get("email", "").casefold() == self.sender.casefold()
            for s in response.json()["senders"]
        ):
            raise DeliveryError("Sender is not listed as active in this Brevo account.")

    def send(self, subject, content):
        payload = {
            "sender": {"name": NAME, "email": self.sender},
            "to": [{"email": self.recipient}],
            "subject": subject,
            "htmlContent": content,
        }
        response = requests.post(
            BREVO_ENDPOINT,
            headers=self.headers,
            json=payload,
            timeout=(8, 45),
            allow_redirects=False,
        )
        if response.status_code != 201:
            raise DeliveryError(f"Brevo send returned HTTP {response.status_code}.")
        receipt = response.json().get("messageId")
        if not isinstance(receipt, str) or not receipt.strip():
            raise DeliveryError(
                "Missing Brevo message ID. Check transactional logs before retrying."
            )
        return receipt.strip()
