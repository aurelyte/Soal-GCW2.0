---
title: "Lost in Translation"
ctf: "GCW 2.0 Finals"
difficulty: "medium"
flag_format: "GCW{...}"
author: "zennova"
---

# Lost in Translation

## Summary

`Lost in Translation` is a two-stage Miscellaneous challenge. 
Stage 1 is a speed programming challenge accessed via `nc` where players must rapidly solve basic arithmetic and hex encoding questions to unlock Stage 2. 
Stage 2 presents a custom esoteric stack/accumulator-based language program (`dialecto.txt`). Players must reverse-engineer the instruction semantics from a provided hint file and build an interpreter to recover the hidden flag.

## Challenge Detail

**Objective:**
Answer 50 questions quickly (< 1.5 seconds per question) to unlock the second stage, then decode the esoteric language.

**Entry Point:**
```text
nc [IP/domain] 1644
```

---

## Intended Solve

### Step 1: Automate the Speed Challenge (Stage 1)

Connecting to the server manually reveals the timing constraint:

```bash
nc the-ip 1644
```

Output:
```text
Welcome to Lost in Translation.
Answer quickly or get cut off.
You'll get to the next stage if you answer correctly.
The answers must be exact.

[1/50] Translate 'CTF' to hex.
> 435446
OK

[2/50] What is 872 + 130?
> 
Too slow. Connection closed.
```

To beat the 1.5-second timer for 50 rounds, we must script it. We write a pwntools script (`solveStage1.py`) that uses regex to parse the incoming questions, calculates the answers instantly, and sends them back.

**solveStage1.py:**
```python
from pwn import *
import re

HOST = "the-ip"
PORT = 1644

def solve(r):
    r.recvuntil(b"\n\n")

    for i in range(50):
        line = r.recvuntil(b"> ").decode()
        log.info(f"Q: {line.strip()}")

        add_match = re.search(r"What is (\d+) \+ (\d+)\?", line)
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

    result = r.recvall(timeout=3)
    log.success(result.decode())

r = remote(HOST, PORT)
solve(r)
```

Running the solver:

```bash
python3 solveStage1.py
```

Output:
```text
[+] Opening connection to the-ip on port 1644: Done
[*] Q: [1/50] What is 443 + 469?
    >
[*] A: 912 -> OK
[*] Q: [2/50] What is 466 + 803?
    >
[*] A: 1269 -> OK
...
[*] Q: [50/50] Translate 'GCW' to hex.
    >
[*] A: 474357 -> OK
[+] Receiving all data: Done (155B)
[*] Closed connection to localhost port 1644
[+] 
    Nice. You survived stage 1.
    Stage 2 unlocked: https://drive.google.com/drive/folders/1myUdM9fILGTdgZnnM74oggFHz8Br70bf?usp=sharing
    A new language awaits.
```

### Step 2: Decode the Esoteric Language (Stage 2)

Opening the provided Google Drive link gives us `dialecto.txt` (the encoded program) and `baca aku untuk petunjuk, kalo gamau gausah.txt` (the hint). 

The hint reveals a custom accumulator-based language with the following semantics:
- `total` starts at `0` and acts as an 8-bit accumulator (wraps at 256 using modulo 256).
- `ADD X` → `total = (total + X) & 0xFF`
- `XOR X` → `total = total ^ X`
- `OUT` → `print chr(total)` (outputs the current accumulator as an ASCII character)

We can build a simple Python interpreter to run `dialecto.txt`.

**solveStage2.py:**
```python
import sys

def run(program: str):
    total = 0
    output = []
    
    for line in program.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        
        if line == "OUT":
            output.append(chr(total))
        elif line.startswith("ADD "):
            x = int(line.split()[1])
            total = (total + x) & 0xFF
        elif line.startswith("XOR "):
            x = int(line.split()[1])
            total = total ^ x
        else:
            print(f"[!] Unknown instruction: {line}")
    
    return "".join(output)

program = sys.stdin.read()
print(run(program))
```

Execute the interpreter on the encoded `dialecto.txt` file to reconstruct the flag:

```bash
python3 testStage2.py < dialecto.txt
```

Output:
```text
GCW{when_yh_bisa_ikutan_#kaburajadulu_jujur_muak_juga_lama2_gwe_aku_saya}
```

## Flag

```text
GCW{when_yh_bisa_ikutan_#kaburajadulu_jujur_muak_juga_lama2_gwe_aku_saya}
```

