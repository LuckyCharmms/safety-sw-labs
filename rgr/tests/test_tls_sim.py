import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from tls_sim import crypto
from tls_sim.protocol import Channel, HandshakeError, client_handshake, server_handshake

PRIVATE_KEY = crypto.generate_server_keypair()


def connect_pair(server_log=None, between=None):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    result = {}

    def serve():
        connection, _ = listener.accept()
        channel = Channel(connection, "S")
        try:
            result["session"] = server_handshake(channel, PRIVATE_KEY)
        except HandshakeError as error:
            result["error"] = error
        result["channel"] = channel

    thread = threading.Thread(target=serve)
    thread.start()
    client_channel = Channel(socket.create_connection(("127.0.0.1", port)), "C")
    return client_channel, result, thread, listener


class CryptoTests(unittest.TestCase):
    def test_prf_length_and_determinism(self):
        first = crypto.prf(b"secret", b"label", b"seed", 100)
        self.assertEqual(len(first), 100)
        self.assertEqual(first, crypto.prf(b"secret", b"label", b"seed", 100))
        self.assertNotEqual(first, crypto.prf(b"secret", b"other", b"seed", 100))
        self.assertEqual(first[:40], crypto.prf(b"secret", b"label", b"seed", 40))

    def test_premaster_rsa_roundtrip(self):
        premaster = crypto.make_premaster()
        self.assertEqual(len(premaster), 48)
        encrypted = crypto.encrypt_premaster(crypto.public_key_pem(PRIVATE_KEY), premaster)
        self.assertNotEqual(encrypted, premaster)
        self.assertEqual(crypto.decrypt_premaster(PRIVATE_KEY, encrypted), premaster)

    def test_both_sides_derive_same_keys(self):
        client_random, server_random = os.urandom(32), os.urandom(32)
        premaster = crypto.make_premaster()
        keys_a = crypto.derive_session_keys(crypto.derive_master_secret(premaster, client_random, server_random),
                                            client_random, server_random)
        keys_b = crypto.derive_session_keys(crypto.derive_master_secret(premaster, client_random, server_random),
                                            client_random, server_random)
        self.assertEqual(keys_a, keys_b)
        self.assertNotEqual(keys_a.client_write_key, keys_a.server_write_key)
        other = crypto.derive_session_keys(crypto.derive_master_secret(premaster, os.urandom(32), server_random),
                                           client_random, server_random)
        self.assertNotEqual(keys_a.client_write_key, other.client_write_key)

    def test_record_tampering_detected(self):
        key, salt = os.urandom(32), os.urandom(4)
        frame = crypto.RecordProtector(key, salt).seal(crypto.CONTENT_APPLICATION, b"secret message")
        broken = bytearray(frame)
        broken[-1] ^= 1
        with self.assertRaises(crypto.RecordError):
            crypto.RecordOpener(key, salt).open(bytes(broken))

    def test_replay_and_reorder_detected(self):
        key, salt = os.urandom(32), os.urandom(4)
        protector, opener = crypto.RecordProtector(key, salt), crypto.RecordOpener(key, salt)
        first = protector.seal(crypto.CONTENT_APPLICATION, b"one")
        second = protector.seal(crypto.CONTENT_APPLICATION, b"two")
        self.assertEqual(opener.open(first)[1], b"one")
        with self.assertRaises(crypto.RecordError):
            opener.open(first)
        with self.assertRaises(crypto.RecordError):
            crypto.RecordOpener(key, salt).open(second)
        self.assertEqual(opener.open(second)[1], b"two")

    def test_ciphertext_hides_plaintext(self):
        key, salt = os.urandom(32), os.urandom(4)
        frame = crypto.RecordProtector(key, salt).seal(crypto.CONTENT_APPLICATION, "Привіт".encode())
        self.assertNotIn("Привіт".encode(), frame)


class HandshakeTests(unittest.TestCase):
    def test_full_handshake_chat_and_file(self):
        client_channel, result, thread, listener = connect_pair()
        client = client_handshake(client_channel)
        thread.join()
        server = result["session"]
        self.assertEqual(client.keys, server.keys)

        client.send_text("Привіт, сервере!")
        self.assertEqual(server.receive(), ("text", "Привіт, сервере!"))
        server.send_text("Привіт, клієнте!")
        self.assertEqual(client.receive(), ("text", "Привіт, клієнте!"))

        payload = ("Рядок тексту для передачі.\n" * 300).encode("utf-8")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "note.txt"
            path.write_bytes(payload)
            client.send_file(path)
        event = server.receive()
        self.assertEqual(event[0], "file")
        self.assertEqual(event[1], "note.txt")
        self.assertEqual(event[2], payload)
        self.assertTrue(event[3])

        for item in (client_channel, result["channel"]):
            self.assertNotIn("Привіт".encode(), b"".join(data for _, data in item.tap[2:]))
        client_channel.close()
        result["channel"].close()
        listener.close()

    def test_tampered_client_hello_fails_at_finished(self):
        proxy_listener = socket.socket()
        proxy_listener.bind(("127.0.0.1", 0))
        proxy_listener.listen(1)
        server_listener = socket.socket()
        server_listener.bind(("127.0.0.1", 0))
        server_listener.listen(1)
        outcome = {}

        def serve():
            connection, _ = server_listener.accept()
            try:
                server_handshake(Channel(connection, "S"), PRIVATE_KEY)
            except HandshakeError as error:
                outcome["server"] = error
            finally:
                connection.close()

        def proxy():
            client_side, _ = proxy_listener.accept()
            server_side = socket.create_connection(("127.0.0.1", server_listener.getsockname()[1]))
            client_ch, server_ch = Channel(client_side), Channel(server_side)
            hello = bytearray(client_ch.recv())
            marker = hello.index(b'"random":"') + len(b'"random":"')
            hello[marker] = ord("0") if hello[marker] != ord("0") else ord("1")
            server_ch.send(bytes(hello))
            for source, target in ((server_ch, client_ch), (client_ch, server_ch), (client_ch, server_ch)):
                frame = source.recv()
                if frame is not None:
                    target.send(frame)
            client_side.close()
            server_side.close()

        threads = [threading.Thread(target=serve), threading.Thread(target=proxy)]
        for thread in threads:
            thread.start()
        client_channel = Channel(socket.create_connection(("127.0.0.1", proxy_listener.getsockname()[1])), "C")
        with self.assertRaises(HandshakeError):
            client_handshake(client_channel)
        for thread in threads:
            thread.join(timeout=5)
        self.assertIn("server", outcome)
        client_channel.close()
        proxy_listener.close()
        server_listener.close()


if __name__ == "__main__":
    unittest.main()
