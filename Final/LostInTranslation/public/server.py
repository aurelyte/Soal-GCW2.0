#!/usr/bin/env python3
import random
import socket
import threading

HOST = "0.0.0.0"
PORT = 1644
ROUNDS = 50
TIME_LIMIT = 1.5

GDRIVE_URL = "https://drive.google.com/drive/folders/1myUdM9fILGTdgZnnM74oggFHz8Br70bf?usp=sharing"


def q_add():
    a = random.randint(100, 999)
    b = random.randint(100, 999)
    return f"What is {a} + {b}?", str(a + b)


def q_hex():
    text = random.choice(["GCW", "heker", "OsamuDazai", "CTF", "dukun", "HelloWorld", "GegeAkutami", "kingFerrari"])
    return f"Translate {text!r} to hex.", text.encode().hex()


QUESTION_TYPES = [q_add, q_hex]


def recv_line(conn, limit=TIME_LIMIT):
    conn.settimeout(limit)
    data = b""
    while not data.endswith(b"\n"):
        chunk = conn.recv(1)
        if not chunk:
            raise ConnectionError("client disconnected")
        data += chunk
        if len(data) > 1024:
            raise ConnectionError("line too long")
    return data.decode(errors="ignore").strip()


def handle_client(conn, addr):
    try:
        conn.sendall(b"Welcome to Lost in Translation.\n")
        conn.sendall(b"Answer quickly or get cut off.\n")
        conn.sendall(b"You'll get to the next stage if you answer correctly.\n")
        conn.sendall(b"The answers must be exact.\n\n")

        for i in range(1, ROUNDS + 1):
            qfunc = random.choice(QUESTION_TYPES)
            question, answer = qfunc()

            conn.sendall(f"[{i}/{ROUNDS}] {question}\n> ".encode())

            try:
                user = recv_line(conn)
            except (socket.timeout, ConnectionError):
                conn.sendall(b"\nToo slow. Connection closed.\n")
                return

            if user.lower() != answer.lower():
                conn.sendall(b"\nWrong. Connection closed.\n")
                return

            conn.sendall(b"OK\n\n")

        conn.sendall(b"Nice. You survived stage 1.\n")
        conn.sendall(f"Stage 2 unlocked: {GDRIVE_URL}\n".encode())
        conn.sendall(b"A new language awaits.\n")

    finally:
        conn.close()


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.bind((HOST, PORT))
        s.listen(100)

        print(f"Listening on {HOST}:{PORT}")
        while True:
            conn, addr = s.accept()

            threading.Thread(
                target=handle_client,
                args=(conn, addr),
                daemon=True
            ).start()


if __name__ == "__main__":
    main()