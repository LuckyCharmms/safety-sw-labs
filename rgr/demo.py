import hashlib
import socket
import threading
from pathlib import Path

from tls_sim import crypto
from tls_sim.protocol import Channel, client_handshake, hexview, server_handshake

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
OUT.mkdir(exist_ok=True)
lock = threading.Lock()
sections = {}


def say(section, text):
    with lock:
        sections.setdefault(section, []).append(text)
        print(text)


def main():
    private_key = crypto.generate_server_keypair()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    say("setup", f"# сервер: згенеровано пару RSA-2048, слухає 127.0.0.1:{port}")

    holder = {}

    def serve():
        connection, address = listener.accept()
        channel = Channel(connection, "S")
        holder["channel"] = channel
        session = server_handshake(channel, private_key, log=lambda t: say("handshake", f"[СЕРВЕР] {t}"))
        holder["session"] = session
        say("chat", "[СЕРВЕР] чекаю на повідомлення клієнта")
        event = session.receive()
        say("chat", f"[СЕРВЕР] отримано текст: «{event[1]}»")
        session.send_text("Привіт, клієнте! Рукостискання пройшло успішно.")
        event = session.receive()
        say("chat", f"[СЕРВЕР] отримано текст: «{event[1]}»")
        event = session.receive()
        _, name, data, ok = event
        (HERE / "out" / f"server_received_{name}").write_bytes(data)
        say("chat", f"[СЕРВЕР] отримано файл «{name}», {len(data)} байт, SHA-256 {'збігається' if ok else 'НЕ збігається'}: {hashlib.sha256(data).hexdigest()[:32]}…")
        session.send_text(f"Файл «{name}» отримано, {len(data)} байт.")

    thread = threading.Thread(target=serve)
    thread.start()
    channel = Channel(socket.create_connection(("127.0.0.1", port)), "C")
    session = client_handshake(channel, log=lambda t: say("handshake", f"[КЛІЄНТ] {t}"))
    thread.join(timeout=0.5)
    while "session" not in holder:
        pass
    server_session = holder["session"]
    same = session.keys == server_session.keys
    say("handshake", f"# перевірка: сеансові ключі клієнта і сервера однакові — {same}")

    session.send_text("Привіт, сервере! Це перше захищене повідомлення.")
    say("chat", "[КЛІЄНТ] надіслано: «Привіт, сервере! Це перше захищене повідомлення.»")
    reply = session.receive()
    say("chat", f"[КЛІЄНТ] отримано текст: «{reply[1]}»")
    session.send_text("Секрет для сервера: пароль від сейфа 4815162342")
    say("chat", "[КЛІЄНТ] надіслано: «Секрет для сервера: пароль від сейфа 4815162342»")
    sample = HERE / "samples" / "message.txt"
    session.send_file(sample)
    say("chat", f"[КЛІЄНТ] надіслано файл «{sample.name}», {sample.stat().st_size} байт (фрагментами по 1024 байти)")
    reply = session.receive()
    say("chat", f"[КЛІЄНТ] отримано текст: «{reply[1]}»")
    thread.join()

    say("wire", "# що бачить перехоплювач у мережі (кадри з точки зору клієнта; C → — до сервера, C ← — від сервера)")
    sniffed = b""
    for index, (direction, payload) in enumerate(channel.tap, 1):
        sniffed += payload
        if payload.startswith(b"{"):
            kind = payload.decode("utf-8", "replace").split('"type":"')[1].split('"')[0] if b'"type"' in payload else "?"
            say("wire", f"{index:>2}. {direction} {len(payload):>5} байт  ВІДКРИТИЙ JSON ({kind}): {payload[:70].decode('utf-8', 'replace')}…")
        else:
            kind = {crypto.CONTENT_HANDSHAKE: "Finished", crypto.CONTENT_APPLICATION: "application data"}[payload[0]]
            say("wire", f"{index:>2}. {direction} {len(payload):>5} байт  ЗАШИФРОВАНИЙ запис ({kind}, seq={int.from_bytes(payload[1:9], 'big')}): {payload[9:25].hex()}…")
    for secret in ("Привіт", "пароль від сейфа", "Шановний сервере"):
        say("wire", f"# у трафіку є фраза «{secret}»? {secret.encode() in sniffed}")

    say("attacks", "# атака 1: біт шифротексту змінено під час передачі")
    protector = crypto.RecordProtector(server_session.keys.client_write_key, server_session.keys.client_write_salt)
    protector.sequence = server_session._opener.expected
    frame = protector.seal(crypto.CONTENT_APPLICATION, b"\x01" + "переказ 100 грн".encode())
    broken = bytearray(frame)
    broken[-1] ^= 0x01
    opener = crypto.RecordOpener(server_session.keys.client_write_key, server_session.keys.client_write_salt)
    opener.expected = server_session._opener.expected
    try:
        opener.open(bytes(broken))
    except crypto.RecordError as error:
        say("attacks", f"   сервер відхилив запис: {error}")
    say("attacks", "# атака 2: повтор (replay) раніше перехопленого запису")
    opener.expected = server_session._opener.expected
    protector2 = crypto.RecordProtector(server_session.keys.client_write_key, server_session.keys.client_write_salt)
    protector2.sequence = server_session._opener.expected
    first = protector2.seal(crypto.CONTENT_APPLICATION, b"\x01" + "переказ 100 грн".encode())
    opener.open(first)
    say("attacks", "   перша доставка запису прийнята")
    try:
        opener.open(first)
    except crypto.RecordError as error:
        say("attacks", f"   повторну доставку відхилено: {error}")

    channel.close()
    holder["channel"].close()
    listener.close()
    for name, lines in sections.items():
        (OUT / f"{name}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
