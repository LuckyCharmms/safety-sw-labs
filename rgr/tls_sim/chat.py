import sys
import threading
from pathlib import Path


def run_chat(session, save_dir="received", name="ви"):
    Path(save_dir).mkdir(exist_ok=True)
    done = threading.Event()
    closing = threading.Event()

    def listen():
        try:
            while True:
                event = session.receive()
                if event[0] == "text":
                    print(f"\r<співрозмовник> {event[1]}\n{name}> ", end="", flush=True)
                elif event[0] == "file":
                    _, file_name, data, ok = event
                    target = Path(save_dir) / Path(file_name).name
                    target.write_bytes(data)
                    status = "SHA-256 збігається" if ok else "УВАГА: SHA-256 не збігається"
                    print(f"\r[отримано файл {target} ({len(data)} байт), {status}]\n{name}> ", end="", flush=True)
                else:
                    print("\r[співрозмовник завершив сеанс]")
                    break
        except Exception as error:
            if not closing.is_set():
                print(f"\r[помилка каналу: {error}]")
        finally:
            done.set()

    threading.Thread(target=listen, daemon=True).start()
    print("Захищений канал відкрито. Введіть повідомлення; /file <шлях> — надіслати файл; /quit — вийти.")
    try:
        while not done.is_set():
            line = sys.stdin.readline()
            if not line or line.strip() == "/quit":
                closing.set()
                session.close()
                break
            line = line.rstrip("\n")
            if line.startswith("/file "):
                session.send_file(line[6:].strip())
            elif line:
                session.send_text(line)
            print(f"{name}> ", end="", flush=True)
    except (BrokenPipeError, ConnectionResetError):
        pass
