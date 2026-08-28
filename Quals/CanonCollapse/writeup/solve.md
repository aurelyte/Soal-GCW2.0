---
title: "Canon Collapse"
ctf: "GCW 2.0 Quals"
difficulty: medium-hard
flag_format: "GCW{...}"
author: "zennova"
---

# Canon Collapse

## Summary

`Canon Collapse` is a chained BMP steganography and reversing challenge. Players
must parse BMP/ICC metadata, undo a routed high-word pixel stream, decrypt an
`E42C` container into a password-protected ZIP, then reverse a stripped Rust ELF
to recover the final fragment.

The important pivots are realizing that the ZIP is embedded not sequentially but routed using stride and start parameters defined in the BMP header's reserved fields, and bypassing the fake flags in the Rust binary by supplying the correct token and route anchor via command-line arguments.

## Challenge Detail

Artifacts:

```text
res.bmp
```

SHA-256:

```text
4386f7e2d620eae9ae696d6356ecc8ec7cd28fced91bbe241e783da24a991a16  res.bmp
```

## Intended Solve

Set up:

```bash
IMG=artifacts/res.bmp
WORK=/tmp/canon-collapse
mkdir -p "$WORK"
```

### Step 1: Basic Inspection

The image is a valid 32-bit BMP V5 file. The important fields are:
- ICC `cprt` metadata: ROT13 text `cnff=rnegu42_pnaba`
- BMP file-header reserved fields: start `31337`, stride `7919`
- pixel data offset: `728`

```bash
file "$IMG"
```

Output:
```text
artifacts/res.bmp: PC bitmap, Windows 98/2000 and newer format, 960 x 93 x 32, hotspot 31337x7919, cbSize 357848, bits offset 728
```

The BMP header has nonzero reserved fields. Interpret them as unsigned little-endian 16-bit values:

```bash
python3 - <<'PY'
import struct
from pathlib import Path
data = Path("artifacts/res.bmp").read_bytes()
print("reserved/start,stride =", struct.unpack_from("<HH", data, 6))
print("pixel offset =", struct.unpack_from("<I", data, 10)[0])
PY
```

Output:
```text
reserved/start,stride = (31337, 7919)
pixel offset = 728
```

### Step 2: Decode The ICC Password

```bash
exiftool "$IMG" | grep -i 'Profile Copyright'
```

Output:
```text
Profile Copyright               : cnff=rnegu42_pnaba
```

The metadata contains ROT13 text. Decode it:

```bash
python3 - <<'PY'
import codecs
print(codecs.decode("cnff=rnegu42_pnaba", "rot_13"))
PY
```

Output:
```text
pass=earth42_canon
```

### Step 3: Recover And Decrypt The Routed Container

Take bytes 2 and 3 from each 4-byte pixel to collect the high-word lane. The sequential high-word lane is a decoy. The real stream is routed: `pixel_index = (31337 + pair_index * 7919) % pixel_count`.

Recover the first 24 routed bytes to parse the `E42C` header, then recover `24 + zip_len` routed bytes and decrypt using an `xorshift` stream seeded from the header. 

```bash
python3 - <<'PY'
import codecs, struct, zlib
from pathlib import Path

IMG = Path("artifacts/res.bmp")
data = IMG.read_bytes()
start, stride = struct.unpack_from("<HH", data, 6)
pixel_off = struct.unpack_from("<I", data, 10)[0]
pixels = data[pixel_off:]
high = bytearray()
for i in range(0, len(pixels), 4):
    high.extend(pixels[i+2:i+4])

def routed(count):
    pixel_count = len(high) // 2
    out = bytearray()
    for pair in range((count + 1) // 2):
        idx = (start + pair * stride) % pixel_count
        out.extend(high[idx*2:idx*2+2])
    return bytes(out[:count])

header = routed(24)
magic = header[:4]
version, flags, zip_len, crc, seed, mask = struct.unpack_from("<HHIIII", header, 4)
print(magic, version, hex(flags), zip_len, hex(crc), hex(seed), hex(mask))

def stream(seed):
    seed &= 0xffffffff
    while True:
        seed ^= (seed << 13) & 0xffffffff
        seed ^= (seed >> 17) & 0xffffffff
        seed ^= (seed << 5) & 0xffffffff
        seed &= 0xffffffff
        rot = ((seed >> 11) | ((seed << 21) & 0xffffffff)) & 0xffffffff
        yield (seed ^ rot ^ 0xa7) & 0xff

container = routed(24 + zip_len)
cipher = container[24:]
ks = stream(seed)
plain = bytes(b ^ next(ks) ^ ((mask + i * 17) & 0xff) for i, b in enumerate(cipher))
assert plain.startswith(b"PK\x03\x04")
assert zlib.crc32(plain) & 0xffffffff == crc
Path("/tmp/canon-collapse/envelope.zip").write_bytes(plain)
print("wrote /tmp/canon-collapse/envelope.zip")
PY
```

Output:
```text
b'E42C' 3 0x42 177175 0x42878fa2 0x4191b169 0x5a
wrote /tmp/canon-collapse/envelope.zip
```

### Step 4: Extract The Inner ZIP

```bash
unzip -q -P earth42_canon "$WORK/envelope.zip" -d "$WORK/inner"
find "$WORK/inner" -maxdepth 1 -type f -printf '%f\n' | sort
```

Output:
```text
ALPHA_FRAGMENT.txt
canon_integrity
E42_DISPATCH.log
```

```bash
cat "$WORK/inner/ALPHA_FRAGMENT.txt"
```

Output:
```text
part 1: GCW{w1th_Gr34T_
```

```bash
cat "$WORK/inner/E42_DISPATCH.log"
```

Output:
```text
[E42//SPIDER-SOCIETY//DISPATCH//FRAGMENT]
timestamp=????-??-??T??:??:??Z
routing=UNSTABLE
operator=SIGMA-ALGO-CANON

Archive opened. That only proves the wrapper was weak.

The little program in here is the actual gate. It wants a society token and the
Earth-42 route anchor, not the archive passphrase. The token is baked into the
program, just not as a plain string. The route anchor is the one that kept
showing up in the metadata lane.

    chmod +x canon_integrity
    ./canon_integrity --verify <society_token> --route <earth42_anchor>

The useful output goes to stderr. There is at least one fake flag in the noise;
do not trust the first shiny thing that looks submit-ready.

Treasury feed note:
  18000 stayed in the corrupted rupee channel. Nobody fixed it before the relay
  went dark.
```

### Step 5: Reverse Or Run The Integrity Gate

Initial inspection:

```bash
BIN="$WORK/inner/canon_integrity"
chmod +x "$BIN"
file "$BIN"
```

Output:
```text
/tmp/canon-collapse/inner/canon_integrity: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 6.1.0, BuildID[sha1]=098883b1a95b27cf126fafe4a57d829e3cf4ac51, stripped
```

```bash
strings -a "$BIN" | grep -E 'CANON|MIGUEL|STABILIZE|GCW|SP1DER|P0wers|route|verify'
```

Output:
```text
UPX?CANON_RESET
MIGUEL_SIGMA
STABILIZE_42
a formatting trait implementation returned an error when the underlying stream did not/home/zenn/CTF/soal/GCW2.0/QualsMisc/source/reverse/canon_integrity.rs
[E-42] route anchor: locked
[E-42] Spider-Society :: CANON INTEGRITY DAEMON v3.7-rs
CANON_RESETMIGUEL_SIGMASTABILIZE_42GCW{earth42_is_stable}
GCW{miguel_was_right}
GCW{canon_event_restored}
--verify
--route[E-42] canon checksum: REJECT (bad society token or route)
usage: canon_integrity --verify <society_token> --route <earth42_anchor>
```

Testing the fake paths directly prints decoy flags:

```bash
"$BIN" CANON_RESET
```

Output:
```text
[E-42] Spider-Society :: CANON INTEGRITY DAEMON v3.7-rs
[E-42] multiverse routing: UNSTABLE
GCW{canon_event_restored}
```

The real path requires passing the correct token and route anchor args. The verifier reconstructs the token from permuted/obfuscated bytes (recovered by reversing the binary). The route anchor is built from the BMP route fields (`E42:7919:31337`).

```bash
"$BIN" --verify SP1DER_S0CIETY_E42_V3 --route E42:7919:31337 2>&1
```

Output:
```text
[E-42] Spider-Society :: CANON INTEGRITY DAEMON v3.7-rs
[E-42] multiverse routing: UNSTABLE
[E-42] canon checksum: ACCEPT
[E-42] route anchor: locked
part 2:P0wers_CoM3s_ruP1aH_18000_Per_D0ll4R$}
```

### Step 6: One-Shot Solver

The author-side Python solver replicates all these steps to extract the flag automatically:

```bash
python3 writeup/solve.py artifacts/res.bmp
```

Output:
```text
GCW{w1th_Gr34T_P0wers_CoM3s_ruP1aH_18000_Per_D0ll4R$}
```

## Flag

```text
GCW{w1th_Gr34T_P0wers_CoM3s_ruP1aH_18000_Per_D0ll4R$}
```

