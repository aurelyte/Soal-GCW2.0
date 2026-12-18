---
title: "Blackwall Protocol"
ctf: "GCW 2.0 Quals"
category: "Forensics / Reversing"
difficulty: "Medium"
flag_format: "GCW{...}"
author: "zennova"
---

# Blackwall Protocol

NetWatch recovered an 80 MiB disk image after Faraday's relay went dark. The
[challenge brief](../README.md) asks you to follow the surviving evidence and
assemble one flag from three fragments. The route starts in a deleted file on a
hidden FAT12 volume, continues in a synthetic memory dump, and ends with the
relay's output decoded from its key material.

## Prepare a working copy

Run this from the repository root on Linux. You need Bash, Python 3, 7-Zip,
The Sleuth Kit (`mmls`, `fls`, `icat`, and `fsstat`), `file`, and the
usual command-line utilities.

```bash
WORK=$(mktemp -d)
cp Quals/BlackWallProtocol/artifacts/ev.img "$WORK/ev.img"
cp Quals/BlackWallProtocol/writeup/solve.py "$WORK/solve.py"
cd "$WORK"
sha256sum ev.img
```

The image's SHA-256 is
`47b13c398b131e3dd3d01e668cb93a9103d85908eadb346184cf1e5964834619`.
All commands below run from this working directory.

## 1. Find the hidden filesystem

`mmls` reads the partition table. It reports one Linux partition starting
at sector `2048` and a long unallocated range beginning at sector `100352`.
The first number is useful as the offset for `fls`, which lists files at that
offset. Find the inode number next to `logs/timeline_hint.txt` and pass it to
`icat` to read the file.

```bash
mmls ev.img
fls -o 2048 -pr ev.img
icat -o 2048 ev.img 20
grep -aob FAT12 ev.img
```

The timeline hint tells you to look past the listed partition for a small
filesystem and to inspect deleted entries. The raw search reports the text
`FAT12` at byte `62914614`. The label is at offset `0x36` within a FAT12
boot sector, so the candidate start sector is
`(62914614 - 0x36) / 512 = 122880`. That sector falls in the unallocated
range. Confirm the filesystem by reading its boot data with `fsstat`.

```bash
FAT=$(( (62914614 - 0x36) / 512 ))
fsstat -f fat -o "$FAT" ev.img | sed -n '1,10p'
```

![Terminal showing the partition layout, timeline hint, FAT12 byte offset, and OLDNET boot data](screenshots/blackwall-layout.png)

## 2. Recover the first fragment and identify the archive

List deleted entries with `-d`. FAT marks a deleted short filename by
overwriting its first byte, which explains names such as `_HARD00.TMP` in
the listing. `fls` prints an entry ID you can pass directly to `icat`.

```bash
fls -f fat -o "$FAT" -dpr ev.img
icat -f fat -o "$FAT" ev.img 5701
icat -f fat -o "$FAT" ev.img 5702
fls -f fat -o "$FAT" -pr ev.img | grep braindance
```

Entry `5701` contains `part 1:GCW{50rry_`. The next entry says the
following fragment lived in `taskhost.exe` memory. The full directory
listing puts `braindance_session.bdl` at entry `17`, and
`icat -f fat -o "$FAT" ev.img 12` identifies it as a damaged archive in
the volume's index.

![Terminal showing the deleted entries, part 1, and the archive entry](screenshots/blackwall-deleted.png)

## 3. Repair the 7z signature on a new file

Read the first 16 bytes of the extracted BDL. Its first six bytes are
`42 44 4c 21 13 37` (`BDL!` followed by two marker bytes), and the next
two are `00 04`, consistent with a 7z version field. Try restoring the
standard six-byte 7z signature, then let 7-Zip validate the result.

```bash
icat -f fat -o "$FAT" ev.img 17 > braindance_session.bdl
xxd -l 16 braindance_session.bdl
cp braindance_session.bdl braindance_session.7z
printf '\x37\x7a\xbc\xaf\x27\x1c' |
  dd of=braindance_session.7z bs=1 count=6 conv=notrunc status=none
xxd -l 16 braindance_session.7z
7z t braindance_session.7z
7z x -oextracted braindance_session.7z
```

The successful archive test confirms the six-byte repair. The parts needed
next are `mem/MEMORY.DMP`, the process snapshots in `reports/`, and the
key material in `keys/`.

![Terminal showing the original and repaired signatures and the successful 7-Zip test](screenshots/blackwall-archive.png)

## 4. Reassemble the hidden process's memory fragment

The archive already contains synthetic process reports. `pslist` shows the
linked, active list, while the supplied `psscan` lists records recovered
from memory, including records of exited processes. The latter shows two
similar names. PID `1736` (`taskhostw.exe`) has an exit time. PID `1888`
(`taskhost.exe`) has no exit time and is missing from `pslist`. The memory
record for `1888` confirms `LINKED=0`, parent PID `772`, and `13`
threads.

```bash
grep -in 'taskhost' extracted/reports/volatility_ps{list,scan}.txt
MEM=extracted/mem/MEMORY.DMP
strings -a "$MEM" | grep -E '^(PID=1888 |VAD_DUMP pid=1888 )'
cat extracted/keys/derivation.note
```

The `malfind` report points to a tagged memory region for PID `1888`.
In the dump, four `VAD_DUMP` records from that region carry chunks of one
Base64 string. Sort them by slot number before joining. The derivation note
points to the parent PID and live thread count. Multiplying gives
`772 × 13 = 10036`. XOR the decoded bytes with the repeated ASCII digits
`b"10036"`.

```bash
python3 - "$MEM" <<'PY'
import base64
import re
import sys
from pathlib import Path

memory = Path(sys.argv[1]).read_bytes()
process = re.search(rb"PID=1888 PPID=(\d+) THREADS=(\d+) NAME=taskhost.exe", memory)
parent, threads = map(int, process.groups())
chunks = {
    int(slot): chunk
    for slot, chunk in re.findall(
        rb"VAD_DUMP pid=1888 .*?slot=(\d+)/04 .*? data=([A-Za-z0-9+/=]+)",
        memory,
    )
}
assert set(chunks) == set(range(4))
encoded = b"".join(chunks[i] for i in range(4))
ciphertext = base64.b64decode(encoded, validate=True)
key = str(parent * threads).encode("ascii")
print(bytes(value ^ key[i % len(key)] for i, value in enumerate(ciphertext)).decode())
PY
```

The second fragment is `wish_w3_c0uld_`, following the `part 2:` label.

![Terminal showing the pool scan, unlinked process record, numbered memory chunks, and decoded part 2](screenshots/blackwall-memory.png)

## 5. Decode the relay's final fragment

The process handle in the dump and the `TASKHOST.EXE-1888` prefetch
report both point to `d3dcompiler_47.cache`. The environment record
contains `BLACKWALL_ACTIVE=1`. The counterintelligence log mentions
Faraday's ghost path, and the archive contains the matching
`alt_cunningham.key.part`. `file` identifies the cache as a stripped
x86-64 ELF executable.

```bash
strings -a "$MEM" | grep -E '^(HANDLE_TABLE taskhost.exe PID=1888 File|ENV PID=1888)'
grep -i ghost extracted/reports/arasaka_counterintel.log
find extracted -name d3dcompiler_47.cache -exec file {} \;
ls extracted/keys/alt_cunningham.key.part
```

The bundled [solver](solve.py) models the relay in `decrypt_tail()`.
The seed combines a hash of the archived key bytes, the environment string
`BLACKWALL_ACTIVE=1`, and the path
`/home/faraday/.ghost/alt_cunningham.key`. The solver applies the relay's
32-bit mixing operations, XORs the sealed bytes with the resulting stream,
then puts the bytes back in the order specified by the relay's permutation.
You can invoke that function directly with the extracted key.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'
from pathlib import Path
from solve import decrypt_tail

key = Path("extracted/keys/alt_cunningham.key.part").read_bytes()
print(decrypt_tail(key))
PY
python3 solve.py ev.img
```

The direct decode prints `part 3:g0_70_7h3_m00n_70g37h3r}`. The full
solver repeats the evidence extraction and joins the three fragments
without their `part N:` labels.

![Terminal showing the relay evidence, decoded part 3, and the full flag](screenshots/blackwall-relay.png)

## Flag

```text
GCW{50rry_wish_w3_c0uld_g0_70_7h3_m00n_70g37h3r}
```
