---
title: "Canon Collapse"
ctf: "GCW 2.0 Quals"
category: "Steganography / Reversing"
difficulty: "Medium-hard"
flag_format: "GCW{...}"
author: "zennova"
---

# Canon Collapse

The [challenge brief](../README.md) gives you a BMP from the Earth-42 relay.
The picture opens normally. The brief points to bytes stored in the
high-word pixel lane, a custom route through those bytes, and a small verifier
inside the recovered archive. Your goal is to recover both flag fragments
and join them into one `GCW{...}` token.

## Prepare a working copy

Run this from the repository root on x86-64 Linux. You need Bash, Python 3,
ExifTool, Info-ZIP's `unzip`, GNU Binutils (`readelf` and `objdump`), and
`file`. The final verifier is a Linux executable built for x86-64.

```bash
WORK=$(mktemp -d)
cp Quals/CanonCollapse/artifact/res.bmp "$WORK/res.bmp"
cp Quals/CanonCollapse/writeup/solve.py "$WORK/solve.py"
cd "$WORK"
sha256sum res.bmp
```

The expected SHA-256 is
`4386f7e2d620eae9ae696d6356ecc8ec7cd28fced91bbe241e783da24a991a16`.
All commands below run from this working directory.

## 1. Read the route and password from the BMP

```bash
file res.bmp
exiftool -s -ProfileCopyright res.bmp
python3 - <<'PY'
import codecs
import struct
from pathlib import Path

data = Path("res.bmp").read_bytes()
print("start, stride:", struct.unpack_from("<HH", data, 6))
print("pixel offset:", struct.unpack_from("<I", data, 10)[0])
print(codecs.decode("cnff=rnegu42_pnaba", "rot_13"))
PY
```

The file is a `960 × 93` BMP with four bytes per pixel. The unusual values
`31337` and `7919`, shown as a hotspot by `file`, come from two reserved
16-bit fields at byte offsets 6 and 8. The brief's route clue gives them
meaning as the start pixel and stride. The pixel array begins at byte
`728`. The embedded ICC color profile's copyright tag contains
`cnff=rnegu42_pnaba`, which ROT13 turns into `pass=earth42_canon`.

![Terminal showing the BMP dimensions, reserved fields, and decoded ICC password](screenshots/canon-metadata.png)

## 2. Follow the routed pixel lane and recover the ZIP

Split each four-byte pixel into two two-byte words. The high word is bytes
2 and 3 counting from zero. Keep those two bytes in their original order.
There are `960 × 93 = 89280` pixel positions. For each successive pair,
read pixel `(31337 + pair_index × 7919) % 89280`. The modulo wraps the
route back to the beginning of the pixel array when needed.

The first 24 routed bytes start with `E42C`. After the four-byte signature
come a 16-bit version and flags, then 32-bit values for the ZIP length,
CRC32, stream seed, and mask. These integers are little-endian. The
observed values are version `3`, flags `0x42`, length `177175`, CRC32
`0x42878fa2`, seed `0x4191b169`, and mask `0x5a`.

The [bundled solver](solve.py) implements this format in `recover_zip()`.
It reads the declared number of ciphertext bytes after the header,
then XORs each byte with the next byte from a 32-bit xorshift stream and
with `(mask + 17 × byte_index) & 0xff`. The resulting bytes pass two
checks before being saved. They begin with the ZIP signature
`50 4b 03 04`, and their CRC32 matches the header.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 - <<'PY'
import struct
import zlib
from pathlib import Path
from solve import highword_stream, recover_zip, routed_bytes

bmp = Path("res.bmp").read_bytes()
start, stride = struct.unpack_from("<HH", bmp, 6)
lane = highword_stream(bmp)
header = routed_bytes(lane, start, stride, 24)
version, flags, length, crc, seed, mask = struct.unpack_from("<HHIIII", header, 4)
print(f"{header[:4]!r} version={version} flags={flags:#x} length={length}")
print(f"CRC32={crc:#010x} seed={seed:#010x} mask={mask:#04x}")
plain, password, route = recover_zip(bmp)
print(f"ZIP signature={plain[:4].hex(' ')} CRC32={zlib.crc32(plain):#010x}")
Path("envelope.zip").write_bytes(plain)
PY
```

![Terminal showing the routed E42C header, ZIP signature, and matching CRC32](screenshots/canon-route.png)

## 3. Open the archive and read the first fragment

Use the ICC password to extract the verified ZIP. The dispatch log
describes the expected `--verify` and `--route` arguments and points to
`stderr` for the second fragment. The route argument uses stride before
start, so the BMP's values give `E42:7919:31337`.

```bash
unzip -q -P earth42_canon envelope.zip -d inner
ls inner
cat inner/ALPHA_FRAGMENT.txt
cat inner/E42_DISPATCH.log
file inner/canon_integrity
```

`ALPHA_FRAGMENT.txt` contains `part 1: GCW{w1th_Gr34T_`. The archive
password opens the ZIP. To get the society token, inspect the stripped
verifier's code.

![Terminal showing the extracted members, first fragment, and verifier invocation from the dispatch log](screenshots/canon-archive.png)

## 4. Rebuild the society token from the verifier

Start with `strings` to see the verifier messages. The accepting message
and the daemon banner sit in `.rodata`. In this build, the 21 encoded
token bytes start at `0x61d8`, just before the banner at `0x61ed`. The
loop at `0x15a1c` loads that byte array and a destination-index table
starting at `0x6130`. `readelf` shows that the address and file offset
for `.rodata` are both `0x4ec0`, so you can use the two array addresses
directly as offsets into this ELF file.

```bash
strings -a -tx inner/canon_integrity | grep -E 'CANON INTEGRITY|checksum: ACCEPT'
readelf -SW inner/canon_integrity | grep '\.rodata'
objdump -d -Mintel --start-address=0x15a1c --stop-address=0x15a64 inner/canon_integrity
```

The loop reads one destination index as a little-endian 64-bit integer,
adds `cl` to the encoded byte, XORs with `dl`, and stores the decoded
byte at that index. `cl` starts at `0xcf` and gains `0xe3` each time,
equivalent to subtracting `0x1d` modulo 256. `dl` starts at `0xa7` and
gains `0x0d` each time.

```bash
TOKEN=$(python3 - <<'PY'
import struct
from pathlib import Path

binary = Path("inner/canon_integrity").read_bytes()
positions = struct.unpack_from("<21Q", binary, 0x6130)
encoded = binary[0x61d8:0x61d8 + len(positions)]
token = bytearray(len(positions))
addend, mask = 0xcf, 0xa7
for position, value in zip(positions, encoded):
    token[position] = ((value + addend) & 0xff) ^ mask
    addend = (addend - 0x1d) & 0xff
    mask = (mask + 0x0d) & 0xff

print(token.decode("ascii"))
PY
)
printf '%s\n' "$TOKEN"
```

The decoded token is `SP1DER_S0CIETY_E42_V3`.

![Terminal showing the token loop's table offsets and byte operations, followed by the reconstructed token](screenshots/canon-token.png)

## 5. Verify the route and join the fragments

Run the verifier extracted into the temporary directory. `2>&1` combines
standard error and standard output so the second fragment is visible even
if you redirect the result. Use the `ACCEPT` line and the labeled
fragment to identify the successful run among the verifier's other
messages.

```bash
chmod u+x inner/canon_integrity
./inner/canon_integrity --verify "$TOKEN" --route E42:7919:31337 2>&1
python3 solve.py res.bmp
```

The verifier emits `part 2:P0wers_CoM3s_ruP1aH_18000_Per_D0ll4R$}`.
Append it to `GCW{w1th_Gr34T_` without adding spaces or copying the
labels. The last command verifies the assembled flag from the BMP in one
run.

![Terminal showing ACCEPT, the locked route, part 2, and the flag from the full solver](screenshots/canon-flag.png)

## Flag

```text
GCW{w1th_Gr34T_P0wers_CoM3s_ruP1aH_18000_Per_D0ll4R$}
```
