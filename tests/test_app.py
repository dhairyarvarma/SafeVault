import tempfile
import unittest
from pathlib import Path

from app import SafeVault, VaultError, html_text


class SafeVaultSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.vault = SafeVault(str(Path(self.temp.name) / "test.db"), "t" * 40)
        self.user = self.vault.create_user("alice", "alice@example.com", "correct horse battery")
        self.actor = self.vault.authorize(self.vault.authenticate("alice", "correct horse battery")["token"])

    def tearDown(self):
        self.temp.cleanup()

    def test_invalid_profile_and_short_password_are_rejected(self):
        for args in [("a'); DROP TABLE users;--", "a@b.com", "long enough password"),
                     ("bob", "not-an-email", "long enough password"),
                     ("bob", "bob@example.com", "short")]:
            with self.subTest(args=args), self.assertRaises(VaultError):
                self.vault.create_user(*args)

    def test_sql_injection_login_payload_does_not_authenticate(self):
        with self.assertRaises(VaultError) as caught:
            self.vault.authenticate("' OR '1'='1' --", "anything long enough")
        self.assertEqual(caught.exception.status, 401)
        self.assertEqual(len(self.vault.list_users({"role": "admin"})), 1)

    def test_wrong_input_types_do_not_crash_login(self):
        with self.assertRaises(VaultError) as caught:
            self.vault.authenticate("alice", 12345)
        self.assertEqual(caught.exception.status, 401)

    def test_note_validation_and_parameterized_storage(self):
        with self.assertRaises(VaultError):
            self.vault.create_note(self.actor, "", "body")
        note = self.vault.create_note(self.actor, "SQL probe", "'); DROP TABLE notes;--")
        self.assertEqual(self.vault.list_notes(self.actor)[0]["body"], "'); DROP TABLE notes;--")
        self.assertEqual(note["id"], 1)

    def test_role_based_access_control(self):
        with self.assertRaises(VaultError) as caught:
            self.vault.list_users(self.actor)
        self.assertEqual(caught.exception.status, 403)
        admin = self.vault.create_user("admin", "admin@example.com", "admin password long", "admin")
        admin_actor = self.vault.authorize(self.vault.authenticate("admin", "admin password long")["token"])
        self.assertEqual([row["username"] for row in self.vault.list_users(admin_actor)], ["alice", "admin"])

    def test_token_tampering_is_rejected(self):
        token = self.vault.authenticate("alice", "correct horse battery")["token"]
        with self.assertRaises(VaultError):
            self.vault.authorize(token + "x")

    def test_xss_text_is_escaped_before_html_rendering(self):
        self.assertEqual(html_text('<script>alert("x")</script>'),
                         "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;")


if __name__ == "__main__":
    unittest.main()

