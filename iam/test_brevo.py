import secrets
from unittest import TestCase
from unittest.mock import patch

import brevo


class Delivery(TestCase):
    def setUp(self):
        self.values = dict(
            BREVO_API_KEY=secrets.token_hex(18),
            BREVO_SENDER_EMAIL="sender@example.invalid",
            REPORT_EMAIL="owner@example.invalid",
        )
        self.api = brevo.Brevo(*self.values.values())
        self.get = self.enterContext(patch("brevo.requests.get"))
        self.post = self.enterContext(patch("brevo.requests.post"))
        self.get.return_value.status_code = 200
        self.get.return_value.json.return_value = {
            "senders": [{"email": self.api.sender, "active": True}]
        }
        self.post.return_value.status_code = 201
        self.post.return_value.json.return_value = {"messageId": "test-receipt"}

    def test_original_brevo_payload(self):
        self.assertEqual(self.api.send("subject", "<p>test</p>"), "test-receipt")
        args = self.post.call_args
        self.assertEqual(args.args[0], "https://api.brevo.com/v3/smtp/email")
        self.assertFalse(args.kwargs["allow_redirects"])
        self.assertEqual(
            args.kwargs["headers"]["api-key"], self.values["BREVO_API_KEY"]
        )
        body = args.kwargs["json"]
        self.assertEqual(
            body["sender"], dict(name="UK IAM Job Hunter", email=self.api.sender)
        )
        self.assertEqual(body["to"], [dict(email=self.api.recipient)])
        self.assertNotIn(self.values["BREVO_API_KEY"], str(body))

    def test_sender_inactive(self):
        self.get.return_value.json.return_value["senders"][0]["active"] = False
        with self.assertRaises(brevo.DeliveryError):
            self.api.verify_sender()
        self.post.assert_not_called()

    def test_unregistered_sender(self):
        self.get.return_value.json.return_value = {"senders": []}
        with self.assertRaises(brevo.DeliveryError):
            self.api.verify_sender()
        self.post.assert_not_called()

    def test_failure_redaction(self):
        for code in (301, 400, 401, 403, 429, 500):
            self.post.return_value.status_code = code
            self.post.return_value.text = self.values["BREVO_API_KEY"]
            with self.assertRaises(brevo.DeliveryError) as exc:
                self.api.send("a", "b")
            self.assertNotIn(self.values["BREVO_API_KEY"], str(exc.exception))

    def test_no_receipt(self):
        self.post.return_value.json.return_value = {}
        with self.assertRaises(brevo.DeliveryError):
            self.api.send("a", "b")
