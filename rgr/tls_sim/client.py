import argparse
import socket

from .chat import run_chat
from .protocol import Channel, HandshakeError, client_handshake


def main():
    parser = argparse.ArgumentParser(description="Клієнт імітації TLS-рукостискання")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4433)
    args = parser.parse_args()

    channel = Channel(socket.create_connection((args.host, args.port)), "C")
    try:
        session = client_handshake(channel, log=lambda text: print(f"[клієнт] {text}"))
    except HandshakeError as error:
        print(f"[клієнт] рукостискання не вдалося: {error}")
        return
    run_chat(session, save_dir="received_by_client", name="клієнт")
    channel.close()


if __name__ == "__main__":
    main()
