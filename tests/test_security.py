import asyncio
import contextlib
import json
import os
import sqlite3
import ssl
import struct
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from scripts.generate_certs import generate
from securechat.chat import chat_session, close_writer, safe_text
from securechat.protocol import MAX_FRAME, ProtocolError, encode_frame, read_frame
from securechat.tls import certificate_fingerprint, make_context, verify_peer
from securechat.vault import Vault, VaultError

PASSWORD = "test-only-long-passphrase"


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "history.db"

    def make(self):
        with Vault(self.path, PASSWORD, create=True) as vault:
            vault.append({"text": "SECRET-明文-879320", "direction": "out"})
            vault.append({"text": "你好，对端", "direction": "in"})

    def mutate(self, query):
        with sqlite3.connect(self.path) as db:
            db.execute(query)

    def test_round_trip_and_permissions(self):
        self.make()
        with Vault(self.path, PASSWORD) as vault:
            self.assertEqual(vault.entries()[0]["text"], "SECRET-明文-879320")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)

    def test_no_plaintext_on_disk(self):
        self.make()
        self.assertNotIn(b"SECRET-", self.path.read_bytes())
        self.assertNotIn("你好".encode(), self.path.read_bytes())
        self.assertNotIn(PASSWORD.encode(), self.path.read_bytes())
        with sqlite3.connect(self.path) as db:
            self.assertEqual([r[1] for r in db.execute("PRAGMA table_info(records)")],
                             ["seq", "nonce", "ciphertext"])

    def test_wrong_password_rejected_without_overwrite(self):
        self.make()
        before = self.path.read_bytes()
        with self.assertRaises(VaultError):
            Vault(self.path, "wrong-password")
        self.assertEqual(before, self.path.read_bytes())

    def test_empty_vault_also_authenticates_password(self):
        with Vault(self.path, PASSWORD, create=True):
            pass
        with self.assertRaises(VaultError):
            Vault(self.path, "wrong-password")

    def test_short_new_password_rejected(self):
        with self.assertRaises(VaultError):
            Vault(self.path, "short", create=True)
        self.assertFalse(self.path.exists())

    def test_refuse_overwrite(self):
        self.make()
        with self.assertRaises(FileExistsError):
            Vault(self.path, PASSWORD, create=True)

    def test_missing_file_not_created(self):
        with self.assertRaises(FileNotFoundError):
            Vault(self.path, PASSWORD)
        self.assertFalse(self.path.exists())

    def test_simultaneous_open_refused(self):
        with Vault(self.path, PASSWORD, create=True):
            with self.assertRaises(VaultError):
                Vault(self.path, PASSWORD)

    def test_symlink_refused(self):
        self.make()
        alias = self.path.parent / "alias.db"
        alias.symlink_to(self.path)
        with self.assertRaises(OSError):
            Vault(alias, PASSWORD)

    def test_corrupt_ciphertext_rejected(self):
        self.make()
        self.mutate("UPDATE records SET ciphertext=zeroblob(length(ciphertext)) WHERE seq=1")
        with self.assertRaises(VaultError):
            Vault(self.path, PASSWORD)

    def test_deleted_tail_rejected(self):
        self.make()
        self.mutate("DELETE FROM records WHERE seq=2")
        with self.assertRaises(VaultError):
            Vault(self.path, PASSWORD)

    def test_deleted_all_records_rejected(self):
        self.make()
        self.mutate("DELETE FROM records")
        with self.assertRaises(VaultError):
            Vault(self.path, PASSWORD)

    def test_reordered_ciphertext_rejected(self):
        self.make()
        self.mutate("UPDATE records SET ciphertext=(SELECT ciphertext FROM records WHERE seq=2) WHERE seq=1")
        with self.assertRaises(VaultError):
            Vault(self.path, PASSWORD)

    def test_changed_salt_rejected(self):
        self.make()
        self.mutate("UPDATE metadata SET salt=randomblob(16)")
        with self.assertRaises(VaultError):
            Vault(self.path, PASSWORD)

    def test_changed_state_rejected(self):
        self.make()
        self.mutate("UPDATE metadata SET state=zeroblob(length(state))")
        with self.assertRaises(VaultError):
            Vault(self.path, PASSWORD)

    def test_append_after_restart(self):
        self.make()
        with Vault(self.path, PASSWORD) as vault:
            vault.append({"text": "third"})
        with Vault(self.path, PASSWORD) as vault:
            self.assertEqual(len(vault.entries()), 3)
            self.assertEqual(vault.entries()[-1]["text"], "third")

    def test_independent_salts_and_ciphertext(self):
        self.make()
        other = self.path.parent / "other.db"
        with Vault(other, PASSWORD, create=True) as vault:
            vault.append({"text": "SECRET-明文-879320", "direction": "out"})
        with sqlite3.connect(self.path) as a, sqlite3.connect(other) as b:
            self.assertNotEqual(a.execute("SELECT salt FROM metadata").fetchone(),
                                b.execute("SELECT salt FROM metadata").fetchone())
            self.assertNotEqual(a.execute("SELECT ciphertext FROM records WHERE seq=1").fetchone(),
                                b.execute("SELECT ciphertext FROM records WHERE seq=1").fetchone())

    def test_failed_state_update_rolls_back_record_append(self):
        self.make()
        with Vault(self.path, PASSWORD) as vault:
            def deny_state_update(action, table, *_):
                if action == sqlite3.SQLITE_UPDATE and table == "metadata":
                    return sqlite3.SQLITE_DENY
                return sqlite3.SQLITE_OK
            vault._db.set_authorizer(deny_state_update)
            with self.assertRaises(VaultError):
                vault.append({"text": "must not partially commit"})
            vault._db.set_authorizer(None)
            self.assertEqual(vault.count, 2)
            self.assertEqual(len(vault.entries()), 2)
        with Vault(self.path, PASSWORD) as vault:
            self.assertEqual(len(vault.entries()), 2)


class ProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_fragmented_and_multiple_frames(self):
        reader = asyncio.StreamReader()
        raw = encode_frame({"type": "chat", "text": "你好"}) + encode_frame({"type": "close"})

        async def feed():
            for byte in raw:
                reader.feed_data(bytes([byte]))
                await asyncio.sleep(0)
        task = asyncio.create_task(feed())
        self.assertEqual((await read_frame(reader))["text"], "你好")
        self.assertEqual(await read_frame(reader), {"type": "close"})
        await task

    async def test_oversized_frame_rejected_before_body(self):
        reader = asyncio.StreamReader()
        reader.feed_data(struct.pack("!I", MAX_FRAME + 1))
        with self.assertRaises(ProtocolError):
            await read_frame(reader)

    async def test_zero_frame_rejected(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b"\0\0\0\0")
        with self.assertRaises(ProtocolError):
            await read_frame(reader)

    async def test_malformed_json_rejected(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b"\0\0\0\1{")
        with self.assertRaises(ProtocolError):
            await read_frame(reader)

    async def test_truncated_frame(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b"\0\0\0\x05ab")
        reader.feed_eof()
        with self.assertRaises(asyncio.IncompleteReadError):
            await read_frame(reader)

    def test_terminal_escape_sanitized(self):
        self.assertEqual(safe_text("你好\x1b[2J\u202e"), "你好\\u001b[2J\\u202e")


class QueueInput:
    def __init__(self, *lines):
        self.q = asyncio.Queue()
        for line in lines:
            self.q.put_nowait(line)

    async def readline(self):
        return await self.q.get()

    def close(self):
        pass


class TLSTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.pki = generate(cls.root / "certs")
        cls.other = generate(cls.root / "other")
        # Deliberately expired leaf, signed by the otherwise trusted CA.
        ca = x509.load_pem_x509_certificate((cls.pki / "ca.crt").read_bytes())
        ca_key = serialization.load_pem_private_key(
            (cls.pki / "authority-private/ca.key").read_bytes(), password=None)
        bob = x509.load_pem_x509_certificate((cls.pki / "bob/bob.crt").read_bytes())
        now = datetime.now(timezone.utc)
        expired = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expired")]))
            .issuer_name(ca.subject).public_key(bob.public_key()).serial_number(123)
            .not_valid_before(now - timedelta(days=2)).not_valid_after(now - timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
        (cls.root / "expired.crt").write_bytes(expired.public_bytes(serialization.Encoding.PEM))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def context(self, who, server=False, pki=None, cert=None):
        pki = pki or self.pki
        return make_context(server=server, ca=self.pki / "ca.crt",
                            cert=cert or pki / who / f"{who}.crt",
                            key=pki / who / f"{who}.key")

    async def asyncSetUp(self):
        asyncio.get_running_loop().set_debug(False)

    async def exchange(self, client_context, *, hostname="localhost", expected=None, server_pin=None):
        accepted = asyncio.Event()
        expected = expected or certificate_fingerprint(self.pki / "bob/bob.crt")

        async def handler(reader, writer):
            try:
                verify_peer(writer, expected)
                accepted.set()
                writer.write(b"authorized")
                await writer.drain()
            except ProtocolError:
                pass
            finally:
                await close_writer(writer)

        server = await asyncio.start_server(handler, "127.0.0.1", 0,
                                             ssl=self.context("alice", server=True),
                                             ssl_handshake_timeout=2)
        port = server.sockets[0].getsockname()[1]
        writer = None
        data, error = b"", None
        async with server:
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(
                    "127.0.0.1", port, ssl=client_context, server_hostname=hostname), 4)
                verify_peer(writer, server_pin or certificate_fingerprint(self.pki / "alice/alice.crt"))
                data = await asyncio.wait_for(reader.read(100), 4)
            except (ssl.SSLError, OSError, ProtocolError) as exc:
                error = exc
            finally:
                if writer:
                    await close_writer(writer)
        return accepted.is_set(), data, error

    async def test_valid_mutual_authentication(self):
        accepted, data, error = await self.exchange(self.context("bob"))
        self.assertTrue(accepted)
        self.assertEqual(data, b"authorized")
        self.assertIsNone(error)

    async def test_no_client_certificate_rejected(self):
        ctx = ssl.create_default_context(cafile=str(self.pki / "ca.crt"))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["securechat/1"])
        accepted, data, _ = await self.exchange(ctx)
        self.assertFalse(accepted)
        self.assertNotEqual(data, b"authorized")

    async def test_untrusted_client_certificate_rejected(self):
        accepted, data, _ = await self.exchange(self.context("bob", pki=self.other))
        self.assertFalse(accepted)
        self.assertNotEqual(data, b"authorized")

    async def test_wrong_server_name_rejected(self):
        accepted, _, error = await self.exchange(self.context("bob"), hostname="wrong.example")
        self.assertFalse(accepted)
        self.assertIsInstance(error, ssl.SSLCertVerificationError)

    async def test_same_ca_wrong_identity_rejected(self):
        accepted, data, _ = await self.exchange(self.context("alice"))
        self.assertFalse(accepted)
        self.assertNotEqual(data, b"authorized")

    async def test_expired_client_certificate_rejected(self):
        accepted, data, _ = await self.exchange(self.context("bob", cert=self.root / "expired.crt"))
        self.assertFalse(accepted)
        self.assertNotEqual(data, b"authorized")

    async def test_untrusted_server_rejected(self):
        ctx = make_context(server=False, ca=self.other / "ca.crt",
                           cert=self.pki / "bob/bob.crt", key=self.pki / "bob/bob.key")
        accepted, _, error = await self.exchange(ctx)
        self.assertFalse(accepted)
        self.assertIsInstance(error, ssl.SSLCertVerificationError)

    async def test_wrong_pinned_server_rejected(self):
        accepted, data, _ = await self.exchange(self.context("bob"),
                                              server_pin=certificate_fingerprint(self.pki / "bob/bob.crt"))
        # The client refuses application data even though the CA is trusted.
        self.assertNotEqual(data, b"authorized")

    async def test_tls12_rejected(self):
        ctx = self.context("bob")
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        accepted, data, _ = await self.exchange(ctx)
        self.assertFalse(accepted)
        self.assertNotEqual(data, b"authorized")

    async def test_no_alpn_rejected(self):
        ctx = self.context("bob")
        ctx.set_alpn_protocols([])
        accepted, data, _ = await self.exchange(ctx)
        self.assertFalse(accepted)
        self.assertNotEqual(data, b"authorized")

    def test_private_key_permissions_enforced(self):
        path = self.pki / "bob/bob.key"
        path.chmod(0o644)
        try:
            with self.assertRaises(ValueError):
                self.context("bob")
        finally:
            path.chmod(0o600)

    def test_encrypted_pem_private_key_password(self):
        key = serialization.load_pem_private_key((self.pki / "bob/bob.key").read_bytes(), password=None)
        encrypted = self.root / "bob-encrypted.key"
        encrypted.write_bytes(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(b"key-test-password")))
        encrypted.chmod(0o600)
        common = dict(server=False, ca=self.pki / "ca.crt", cert=self.pki / "bob/bob.crt", key=encrypted)
        self.assertIsInstance(make_context(**common, key_password="key-test-password"), ssl.SSLContext)
        with self.assertRaises(ssl.SSLError):
            make_context(**common, key_password="wrong-key-password")
        with self.assertRaises(ssl.SSLError):
            make_context(**common)

    async def test_end_to_end_bidirectional_chat_encrypted_history_and_ack(self):
        a_path, b_path = self.root / "a.db", self.root / "b.db"
        a_input = QueueInput("Alice给Bob的中文消息")
        b_input = QueueInput("Bob回复Alice的中文消息")
        both_received = [asyncio.Event(), asyncio.Event()]
        errors, server_tasks = [], []

        def output_for(index):
            def output(text, **_):
                if text.startswith("\n[对方]"):
                    both_received[index].set()
            return output

        with Vault(a_path, PASSWORD, create=True) as a, Vault(b_path, PASSWORD, create=True) as b:
            async def handler(reader, writer):
                try:
                    await chat_session(reader, writer, a,
                        certificate_fingerprint(self.pki / "bob/bob.crt"),
                        input_source=a_input, output=output_for(0))
                except Exception as exc:
                    errors.append(exc)
                finally:
                    await close_writer(writer)

            def accept(reader, writer):
                server_tasks.append(asyncio.create_task(handler(reader, writer)))

            server = await asyncio.start_server(accept, "127.0.0.1", 0, ssl=self.context("alice", server=True))
            async with server:
                port = server.sockets[0].getsockname()[1]
                reader, writer = await asyncio.open_connection("127.0.0.1", port,
                    ssl=self.context("bob"), server_hostname="localhost")
                client = asyncio.create_task(chat_session(reader, writer, b,
                    certificate_fingerprint(self.pki / "alice/alice.crt"),
                    input_source=b_input, output=output_for(1)))
                await asyncio.wait_for(asyncio.gather(*(e.wait() for e in both_received)), 5)
                a_input.q.put_nowait("/quit")
                await asyncio.wait_for(asyncio.gather(client, *server_tasks), 5)
                await close_writer(writer)
            self.assertEqual(errors, [])
            for vault in (a, b):
                messages = [e for e in vault.entries() if e["event"] == "message"]
                self.assertEqual(len(messages), 2)
                self.assertEqual({e["direction"] for e in messages}, {"in", "out"})
                self.assertTrue(any(e["event"] == "ack" for e in vault.entries()))
        for path in (a_path, b_path):
            self.assertNotIn("中文消息".encode(), path.read_bytes())
            with Vault(path, PASSWORD) as vault:
                self.assertEqual(len([e for e in vault.entries() if e["event"] == "message"]), 2)


if __name__ == "__main__":
    unittest.main()
