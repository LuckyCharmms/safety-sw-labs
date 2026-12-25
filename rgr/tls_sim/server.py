import argparse
import socket

from . import crypto
from .chat import run_chat
from .protocol import Channel, HandshakeError, server_handshake


def main():
    parser = argparse.ArgumentParser(description="Сервер імітації TLS-рукостискання")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4433)
    args = parser.parse_args()

    private_key = crypto.generate_server_keypair()
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.host, args.port))
    listener.listen(1)
    print(f"[сервер] RSA-2048 ключову пару згенеровано, слухаю {args.host}:{args.port}")
    connection, address = listener.accept()
    print(f"[сервер] підключення від {address[0]}:{address[1]}")
    channel = Channel(connection, "S")
    try:
        session = server_handshake(channel, private_key, log=lambda text: print(f"[сервер] {text}"))
    except HandshakeError as error:
        print(f"[сервер] рукостискання не вдалося: {error}")
        return
    run_chat(session, save_dir="received_by_server", name="сервер")
    channel.close()


if __name__ == "__main__":
    main()
