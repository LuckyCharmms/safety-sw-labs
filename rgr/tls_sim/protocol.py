import hashlib
import json
import os
import struct

from . import crypto

CHUNK_SIZE = 1024

KIND_TEXT = 0x01
KIND_FILE_BEGIN = 0x02
KIND_FILE_CHUNK = 0x03
KIND_FILE_END = 0x04
KIND_CLOSE = 0x05

READY_MESSAGE = "готовий"


class HandshakeError(Exception):
    pass


def hexview(data, head=12):
    shown = data[:head].hex()
    return f"{shown}…({len(data)} байт)" if len(data) > head else f"{shown}({len(data)} байт)"


class Channel:
    def __init__(self, sock, name=""):
        self.sock = sock
        self.name = name
        self.tap = []

    def _recv_exact(self, count):
        data = b""
        while len(data) < count:
            part = self.sock.recv(count - len(data))
            if not part:
                return None
            data += part
        return data

    def send(self, payload):
        self.tap.append((f"{self.name} → ", payload))
        self.sock.sendall(struct.pack(">I", len(payload)) + payload)

    def recv(self):
        header = self._recv_exact(4)
        if header is None:
            return None
        (length,) = struct.unpack(">I", header)
        payload = self._recv_exact(length)
        if payload is not None:
            self.tap.append((f"{self.name} ← ", payload))
        return payload

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def _json_message(**fields):
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _quiet(_text):
    return None


class SecureSession:
    def __init__(self, channel, protector, opener, keys, role):
        self.channel = channel
        self._protector = protector
        self._opener = opener
        self.keys = keys
        self.role = role

    def _send(self, kind, body):
        self.channel.send(self._protector.seal(crypto.CONTENT_APPLICATION, bytes([kind]) + body))

    def send_text(self, text):
        self._send(KIND_TEXT, text.encode("utf-8"))

    def send_file(self, path):
        with open(path, "rb") as file:
            data = file.read()
        self._send(KIND_FILE_BEGIN, _json_message(name=os.path.basename(path), size=len(data),
                                                  sha256=hashlib.sha256(data).hexdigest()))
        for offset in range(0, len(data), CHUNK_SIZE):
            self._send(KIND_FILE_CHUNK, data[offset:offset + CHUNK_SIZE])
        self._send(KIND_FILE_END, b"")

    def close(self):
        self._send(KIND_CLOSE, b"")

    def receive(self):
        file_info, file_data = None, b""
        while True:
            frame = self.channel.recv()
            if frame is None:
                return ("eof",)
            _, plaintext = self._opener.open(frame)
            kind, body = plaintext[0], plaintext[1:]
            if kind == KIND_TEXT:
                return ("text", body.decode("utf-8"))
            if kind == KIND_FILE_BEGIN:
                file_info, file_data = json.loads(body), b""
            elif kind == KIND_FILE_CHUNK:
                file_data += body
            elif kind == KIND_FILE_END:
                digest_ok = hashlib.sha256(file_data).hexdigest() == file_info["sha256"]
                return ("file", file_info["name"], file_data, digest_ok)
            elif kind == KIND_CLOSE:
                return ("close",)


def client_handshake(channel, log=_quiet):
    transcript = b""

    client_random = os.urandom(crypto.RANDOM_LENGTH)
    hello = _json_message(type="client_hello", random=client_random.hex())
    channel.send(hello)
    transcript += hello
    log(f"1. ClientHello надіслано: client_random = {hexview(client_random)}")

    raw = channel.recv()
    if raw is None:
        raise HandshakeError("сервер закрив з'єднання")
    reply = json.loads(raw)
    if reply.get("type") != "server_hello":
        raise HandshakeError("очікувався server_hello")
    transcript += raw
    server_random = bytes.fromhex(reply["random"])
    server_public_pem = reply["public_key"].encode()
    log(f"2. ServerHello отримано: server_random = {hexview(server_random)}, публічний ключ RSA-2048 сервера")
    log("3. Автентифікацію сервера (перевірка сертифіката в CA) пропущено — базовий варіант")

    premaster = crypto.make_premaster()
    encrypted = crypto.encrypt_premaster(server_public_pem, premaster)
    exchange = _json_message(type="client_key_exchange", encrypted_premaster=encrypted.hex())
    channel.send(exchange)
    transcript += exchange
    log(f"4. premaster secret ({hexview(premaster)}) зашифровано відкритим ключем сервера: {hexview(encrypted)}")

    master = crypto.derive_master_secret(premaster, client_random, server_random)
    keys = crypto.derive_session_keys(master, client_random, server_random)
    log(f"5. master secret = PRF(premaster, 'master secret', client_random+server_random) = {hexview(master)}")
    log(f"   сеансові ключі виведено: client_write_key = {hexview(keys.client_write_key, 6)}, "
        f"server_write_key = {hexview(keys.server_write_key, 6)}")

    protector = crypto.RecordProtector(keys.client_write_key, keys.client_write_salt)
    opener = crypto.RecordOpener(keys.server_write_key, keys.server_write_salt)

    verify = crypto.finished_verify_data(master, b"client finished", transcript)
    finished = _json_message(message=READY_MESSAGE, verify_data=verify.hex())
    channel.send(protector.seal(crypto.CONTENT_HANDSHAKE, finished))
    transcript += finished
    log(f"6. Finished клієнта ('{READY_MESSAGE}' + verify_data {verify.hex()}) надіслано, зашифровано сеансовим ключем")

    raw = channel.recv()
    if raw is None:
        raise HandshakeError("сервер закрив з'єднання під час рукостискання")
    try:
        content_type, plaintext = opener.open(raw)
    except crypto.RecordError as error:
        raise HandshakeError(f"Finished сервера не вдалося розшифрувати: {error}") from None
    message = json.loads(plaintext)
    expected = crypto.finished_verify_data(master, b"server finished", transcript)
    if content_type != crypto.CONTENT_HANDSHAKE or message.get("message") != READY_MESSAGE \
            or message.get("verify_data") != expected.hex():
        raise HandshakeError("Finished сервера не пройшов перевірку")
    log("6. Finished сервера розшифровано та перевірено (verify_data збігається)")
    log("7. Рукостискання завершено: подальший обмін — AES-256-GCM із сеансовими ключами")
    return SecureSession(channel, protector, opener, keys, "client")


def server_handshake(channel, private_key, log=_quiet):
    transcript = b""

    raw = channel.recv()
    if raw is None:
        raise HandshakeError("клієнт закрив з'єднання")
    hello = json.loads(raw)
    if hello.get("type") != "client_hello":
        raise HandshakeError("очікувався client_hello")
    transcript += raw
    client_random = bytes.fromhex(hello["random"])
    log(f"1. ClientHello отримано: client_random = {hexview(client_random)}")

    server_random = os.urandom(crypto.RANDOM_LENGTH)
    reply = _json_message(type="server_hello", random=server_random.hex(),
                          public_key=crypto.public_key_pem(private_key).decode())
    channel.send(reply)
    transcript += reply
    log(f"2. ServerHello надіслано: server_random = {hexview(server_random)} + публічний ключ RSA-2048 (приватний лишається на сервері)")
    log("3. Автентифікацію сервера пропущено — базовий варіант")

    raw = channel.recv()
    if raw is None:
        raise HandshakeError("клієнт закрив з'єднання")
    exchange = json.loads(raw)
    if exchange.get("type") != "client_key_exchange":
        raise HandshakeError("очікувався client_key_exchange")
    transcript += raw
    encrypted = bytes.fromhex(exchange["encrypted_premaster"])
    try:
        premaster = crypto.decrypt_premaster(private_key, encrypted)
        if len(premaster) != crypto.PREMASTER_LENGTH:
            raise ValueError("неправильна довжина")
    except ValueError:
        premaster = os.urandom(crypto.PREMASTER_LENGTH)
        log("4. premaster не вдалося розшифрувати — використано випадковий (як у TLS), рукостискання зірветься на Finished")
    else:
        log(f"4. premaster secret розшифровано приватним ключем сервера: {hexview(premaster)}")

    master = crypto.derive_master_secret(premaster, client_random, server_random)
    keys = crypto.derive_session_keys(master, client_random, server_random)
    log(f"5. master secret = {hexview(master)}; сеансові ключі виведено незалежно від клієнта")

    protector = crypto.RecordProtector(keys.server_write_key, keys.server_write_salt)
    opener = crypto.RecordOpener(keys.client_write_key, keys.client_write_salt)

    raw = channel.recv()
    if raw is None:
        raise HandshakeError("клієнт закрив з'єднання під час рукостискання")
    try:
        content_type, plaintext = opener.open(raw)
    except crypto.RecordError as error:
        raise HandshakeError(f"Finished клієнта не вдалося розшифрувати: {error}") from None
    message = json.loads(plaintext)
    expected = crypto.finished_verify_data(master, b"client finished", transcript)
    if content_type != crypto.CONTENT_HANDSHAKE or message.get("message") != READY_MESSAGE \
            or message.get("verify_data") != expected.hex():
        raise HandshakeError("Finished клієнта не пройшов перевірку")
    transcript += plaintext
    log("6. Finished клієнта розшифровано та перевірено (verify_data збігається)")

    verify = crypto.finished_verify_data(master, b"server finished", transcript)
    finished = _json_message(message=READY_MESSAGE, verify_data=verify.hex())
    channel.send(protector.seal(crypto.CONTENT_HANDSHAKE, finished))
    log(f"6. Finished сервера ('{READY_MESSAGE}' + verify_data {verify.hex()}) надіслано, зашифровано сеансовим ключем")
    log("7. Рукостискання завершено: подальший обмін — AES-256-GCM із сеансовими ключами")
    return SecureSession(channel, protector, opener, keys, "server")
