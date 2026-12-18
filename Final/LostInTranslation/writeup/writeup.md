---
title: "Lost in Translation"
ctf: "GCW 2.0 Finals"
category: "Miscellaneous"
difficulty: "Medium"
flag_format: "GCW{...}"
author: "zennova"
---

# Lost in Translation

This challenge gives you a timed quiz over a TCP connection. It unlocks a
download after 50 correct answers. The download contains a program written
in a three-instruction language and a hint that describes how to run it.
Running that program prints a message containing the flag.

## Prepare a local copy

Run this from the repository root. You need Bash, Python 3, Pwntools for
the bundled quiz client, Netcat (`nc`) to inspect the quiz manually, and
`tar` with XZ support for the Stage 2 archive.

```bash
WORK=$(mktemp -d)
cp Final/LostInTranslation/public/server.py "$WORK/"
cp Final/LostInTranslation/writeup/solveStage{1,2}.py "$WORK/"
cd "$WORK"
```

Start the copied server on loopback in this shell. Save the printed
working directory so you can change to it from a second terminal.

```bash
pwd
python3 -u -c 'import server; server.HOST = "127.0.0.1"; server.main()'
```

## 1. Inspect the quiz and clear all 50 rounds

In the second terminal, go to the same working directory and run
`nc 127.0.0.1 1644`. Read the banner and let one question time out to
see how the server behaves. A session closes if you wait too long or
submit a wrong answer. A new connection starts again at question 1.
The server source sets the read timeout to 1.5 seconds.

![Terminal connected to the local quiz showing the first prompt and its timeout](screenshots/lost-timeout.png)

There are two question formats. For `What is 123 + 456?`, send `579`
as decimal text. For `Translate 'CTF' to hex.`, encode each character as
a byte and send the resulting hex digits `435446`, without spaces or
a `0x` prefix. Every answer ends with a newline.

The supplied [client](solveStage1.py) reads up to the `> ` prompt and
uses one regular expression for each question type. It sends the computed
answer immediately, reads `OK`, and continues until the server sends the
unlock message. Change the host placeholder in the temporary copy before
running it.

```bash
sed -i 's/^HOST = "the-ip"$/HOST = "127.0.0.1"/' solveStage1.py
python3 solveStage1.py
```

The question values vary between runs. Check for the final `OK` and the
`Stage 2 unlocked` line after round 50. The screenshot shows an example
of each question type, the last round, and the total count from one local
session.

![Terminal showing two question types, 50 accepted answers, and the Stage 2 unlock message](screenshots/lost-unlock.png)

## 2. Open the Stage 2 archive and find the instruction rules

The link from the server opens a Google Drive folder containing
`stage2.tar.xz` and a separate `Filler` folder. Save the archive as
`stage2.tar.xz` in the temporary working directory. The tested archive
has SHA-256
`c147791962f968113de09058a17bdf4695ed41f629c50f598265f732c8c2dfc3`.
[Stage 2 download folder](https://drive.google.com/drive/folders/1myUdM9fILGTdgZnnM74oggFHz8Br70bf?usp=sharing)

```bash
tar -tJf stage2.tar.xz
mkdir -p stage2
tar -xJf stage2.tar.xz -C stage2
tail -n 14 stage2/baca*.txt
head -n 8 stage2/dialecto.txt
```

The archive contains `dialecto.txt` and a long Indonesian hint file.
Read the end of the hint for the instruction rules. The program stores a
single number called `total`, starting at zero. `ADD X` adds decimal
`X` and keeps the low eight bits with `& 0xff`, so the result wraps at
256. `XOR X` applies bitwise exclusive OR. `OUT` emits the character
represented by the current value and leaves `total` unchanged.

![Terminal showing the archive members, the three instruction rules at the end of the hint, and the opening program lines](screenshots/lost-archive.png)

## 3. Run the interpreter and extract the flag

The first two instructions are `XOR 70` and `OUT`. Starting at zero,
the accumulator becomes `70`, which emits `F`. The next pair is
`ADD 38`, `OUT`, which produces `l` from `108`. The following
`XOR 13` changes `108` to `97`, so the next `OUT` emits `a`.

The [interpreter](solveStage2.py) does the same for every line and joins the
characters into one message. Redirect the program file into its standard
input. Use the `GCW{...}` substring from the message as the answer.

```bash
python3 solveStage2.py < stage2/dialecto.txt | tee decoded.txt
grep -o 'GCW{[^}]*}' decoded.txt
```

![Terminal showing the interpreter's decoded message and the extracted GCW flag](screenshots/lost-flag.png)

## Flag

```text
GCW{when_yh_bisa_ikutan_#kaburajadulu_jujur_muak_juga_lama2_gwe_aku_saya}
```
