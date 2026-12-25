import hashlib
import hmac
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RANDOM_LENGTH = 32
PREMASTER_LENGTH = 48
MASTER_LENGTH = 48
VERIFY_DATA_LENGTH = 12
PROTOCOL_VERSION = b"\x03\x03"

CONTENT_HANDSHAKE = 0x16
CONTENT_APPLICATION = 0x17
CONTENT_ALERT = 0x15


class RecordError(Exception):
    pass


def generate_server_keypair(bits=2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def public_key_pem(private_key):
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def make_premaster():
    return PROTOCOL_VERSION + os.urandom(PREMASTER_LENGTH - len(PROTOCOL_VERSION))


def encrypt_premaster(server_public_pem, premaster):
    public_key = serialization.load_pem_public_key(server_public_pem)
    return public_key.encrypt(premaster, _oaep())


def decrypt_premaster(private_key, encrypted):
    return private_key.decrypt(encrypted, _oaep())


def p_sha256(secret, seed, length):
    output = b""
    a = seed
    while len(output) < length:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        output += hmac.new(secret, a + seed, hashlib.sha256).digest()
    return output[:length]


def prf(secret, label, seed, length):
    return p_sha256(secret, label + seed, length)


def derive_master_secret(premaster, client_random, server_random):
    return prf(premaster, b"master secret", client_random + server_random, MASTER_LENGTH)


@dataclass(frozen=True)
class SessionKeys:
    client_write_key: bytes
    server_write_key: bytes
    client_write_salt: bytes
    server_write_salt: bytes


def derive_session_keys(master_secret, client_random, server_random):
    block = prf(master_secret, b"key expansion", server_random + client_random, 32 + 32 + 4 + 4)
    return SessionKeys(block[0:32], block[32:64], block[64:68], block[68:72])


def finished_verify_data(master_secret, label, transcript):
    return prf(master_secret, label, hashlib.sha256(transcript).digest(), VERIFY_DATA_LENGTH)


class RecordProtector:
    def __init__(self, key, salt):
        self._aead = AESGCM(key)
        self._salt = salt
        self.sequence = 0

    def seal(self, content_type, plaintext):
        sequence = self.sequence
        self.sequence += 1
        header = bytes([content_type]) + sequence.to_bytes(8, "big")
        nonce = self._salt + sequence.to_bytes(8, "big")
        return header + self._aead.encrypt(nonce, plaintext, header)


class RecordOpener:
    def __init__(self, key, salt):
        self._aead = AESGCM(key)
        self._salt = salt
        self.expected = 0

    def open(self, frame):
        if len(frame) < 9 + 16:
            raise RecordError("запис занадто короткий")
        header, ciphertext = frame[:9], frame[9:]
        sequence = int.from_bytes(header[1:9], "big")
        if sequence != self.expected:
            raise RecordError(f"неочікуваний порядковий номер {sequence} (очікувався {self.expected}): повтор або перестановка запису")
        nonce = self._salt + header[1:9]
        try:
            plaintext = self._aead.decrypt(nonce, ciphertext, header)
        except InvalidTag:
            raise RecordError("тег автентифікації не збігається: запис змінено або ключі різні") from None
        self.expected += 1
        return header[0], plaintext
