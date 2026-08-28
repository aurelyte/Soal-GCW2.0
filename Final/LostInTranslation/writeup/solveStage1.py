from pwn import *
import re

HOST = "the-ip"
PORT = 1644

def solve(r):
    # banner
    r.recvuntil(b"\n\n")

    for i in range(50):
        line = r.recvuntil(b"> ").decode()
        log.info(f"Q: {line.strip()}")

        # q_add: "What is 123 + 456?"
        add_match = re.search(r"What is (\d+) \+ (\d+)\?", line)
        # q_hex: "Translate 'Hello' to hex."
        hex_match = re.search(r"Translate '(.+?)' to hex\.", line)

        if add_match:
            a, b = int(add_match.group(1)), int(add_match.group(2))
            ans = str(a + b)
        elif hex_match:
            text = hex_match.group(1)
            ans = text.encode().hex()
        else:
            log.error(f"Unknown question format: {line}")
            return

        r.sendline(ans.encode())
        resp = r.recvuntil(b"\n").strip()
        log.info(f"A: {ans} -> {resp.decode()}")

        if b"Wrong" in resp or b"Too slow" in resp:
            log.failure("Failed")
            return

    # stage 2
    result = r.recvall(timeout=3)
    log.success(result.decode())

r = remote(HOST, PORT)
solve(r)

