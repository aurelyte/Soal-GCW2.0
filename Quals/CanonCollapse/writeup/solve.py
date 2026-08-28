from __future__ import annotations

import codecs
import re
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

CONTAINER_MAGIC = b"E42C"


def read_bmp(path: Path) -> bytes:
    data = path.read_bytes()
    if data[:2] != b"BM":
        raise SystemExit(f"not a BMP file: {path}")
    return data


def icc_profile(data: bytes) -> bytes:
    sig = data.find(b"acsp")
    if sig < 36:
        raise SystemExit("ICC profile signature not found")
    start = sig - 36
    size = struct.unpack_from(">I", data, start)[0]
    profile = data[start : start + size]
    if len(profile) != size:
        raise SystemExit("truncated ICC profile")
    return profile


def profile_copyright(profile: bytes) -> str:
    tag_count = struct.unpack_from(">I", profile, 128)[0]
    table = 132
    for i in range(tag_count):
        entry = table + i * 12
        sig = profile[entry : entry + 4]
        off, size = struct.unpack_from(">II", profile, entry + 4)
        if sig != b"cprt":
            continue
        tag = profile[off : off + size]
        text = tag.decode("utf-16-be", errors="ignore")
        text = "".join(ch for ch in text if 32 <= ord(ch) < 127)
        if "cnff=" in text:
            return text[text.index("cnff=") :]
        cleaned = text.strip("\x00").strip()
        if cleaned:
            return cleaned
    raise SystemExit("ICC copyright metadata not found")


def parse_route(note_rot13: str) -> dict[str, str]:
    clear = codecs.decode(note_rot13, "rot_13")
    if not clear.startswith("pass="):
        raise SystemExit(f"unexpected metadata route note: {clear!r}")
    return {"pass": clear.split("=", 1)[1]}


def highword_stream(data: bytes) -> bytes:
    pixel_off = struct.unpack_from("<I", data, 10)[0]
    pixels = data[pixel_off:]
    if len(pixels) % 4:
        raise SystemExit("unexpected BMP pixel-data alignment")
    out = bytearray()
    for i in range(0, len(pixels), 4):
        out.extend(pixels[i + 2 : i + 4])
    return bytes(out)


def routed_bytes(high: bytes, start: int, stride: int, count: int) -> bytes:
    pixel_count = len(high) // 2
    out = bytearray()
    pair_count = (count + 1) // 2
    for pair_index in range(pair_count):
        pixel_index = (start + pair_index * stride) % pixel_count
        off = pixel_index * 2
        out.extend(high[off : off + 2])
    return bytes(out[:count])


def xorshift_bytes(seed: int):
    seed &= 0xFFFFFFFF
    while True:
        seed ^= (seed << 13) & 0xFFFFFFFF
        seed ^= (seed >> 17) & 0xFFFFFFFF
        seed ^= (seed << 5) & 0xFFFFFFFF
        seed &= 0xFFFFFFFF
        rot = ((seed >> 11) | ((seed << 21) & 0xFFFFFFFF)) & 0xFFFFFFFF
        yield (seed ^ rot ^ 0xA7) & 0xFF


def recover_zip(data: bytes) -> tuple[bytes, str, str]:
    # 1. Decode the ICC profile copyright tag which contains a ROT13 string to get the ZIP password
    route = parse_route(profile_copyright(icc_profile(data)))
    password = route["pass"]

    # 2. Extract start and stride parameters from the BMP header's reserved fields
    start, stride = struct.unpack_from("<HH", data, 6)

    # Extract the high-word lane from the pixels
    high = highword_stream(data)

    # 3. Read the E42C container header using the start/stride routing parameters
    header = routed_bytes(high, start, stride, 24)
    if header[:4] != CONTAINER_MAGIC:
        raise SystemExit("routed high-word stream did not start with E42C")
    version, flags, zip_len, expected_crc, seed, mask = struct.unpack_from("<HHIIII", header, 4)
    if version != 3 or flags != 0x42:
        raise SystemExit("unexpected E42C header values")

    # 4. Extract the full encrypted container using the same routing parameters
    container = routed_bytes(high, start, stride, 24 + zip_len)
    cipher = container[24:]
    stream = xorshift_bytes(seed)

    # 5. Decrypt the container using the xorshift stream and mask to recover the ZIP file
    plain = bytes(
        b ^ next(stream) ^ ((mask + i * 17) & 0xFF)
        for i, b in enumerate(cipher)
    )
    if zlib.crc32(plain) & 0xFFFFFFFF != expected_crc:
        raise SystemExit("inner ZIP CRC mismatch")
    if not plain.startswith(b"PK\x03\x04"):
        raise SystemExit("decrypted payload is not a ZIP")

    route_anchor = f"E42:{stride}:{start}"
    return plain, password, route_anchor


def recover_token() -> str:
    # Simulates reversing the canonical integrity token from the stripped Rust ELF
    # The verifier reconstructs this token from permuted and obfuscated bytes
    token_obf = [
        0x25, 0x2E, 0x5E, 0x26, 0x29, 0x6F, 0xA0, 0x4D, 0x76, 0x8B, 0xBF,
        0x75, 0x93, 0xBD, 0xC9, 0x20, 0x34, 0xD2, 0x03, 0x19, 0x0F,
    ]
    token_perm = [7, 12, 17, 1, 6, 11, 16, 0, 5, 10, 15, 20, 4, 9, 14, 19, 3, 8, 13, 18, 2]
    out = bytearray(len(token_obf))
    for j, pos in enumerate(token_perm):
        add = (j * 29 + 0x31) & 0xFF
        mask = (0xA7 + j * 13) & 0xFF
        out[pos] = ((token_obf[j] - add) & 0xFF) ^ mask
    return out.decode()


def solve(bmp_path: Path) -> str:
    # Recover the inner ZIP archive, password, and route anchor from the BMP
    zip_bytes, password, route_anchor = recover_zip(read_bmp(bmp_path))
    token = recover_token()

    with tempfile.TemporaryDirectory(prefix="canon_collapse.") as tmp:
        work = Path(tmp)
        zip_path = work / "society_envelope_e42.zip"
        zip_path.write_bytes(zip_bytes)
        inner = work / "inner"

        # Extract the recovered ZIP file using the decoded password
        with zipfile.ZipFile(zip_path) as zf:
            zf.extractall(inner, pwd=password.encode())

        # Read the first fragment directly from ALPHA_FRAGMENT.txt
        alpha = next(inner.rglob("ALPHA_FRAGMENT.txt"), None)
        if alpha is None:
            raise SystemExit("ALPHA_FRAGMENT.txt missing")
        alpha_text = alpha.read_text(encoding="utf-8").strip()
        m = re.search(r"part 1:\s*(GCW\{[A-Za-z0-9_$]+_)", alpha_text)
        if not m:
            raise SystemExit(f"unexpected alpha fragment: {alpha_text!r}")
        part1 = m.group(1)

        # Run the integrity gate binary (canon_integrity) passing the correct society token
        # and route anchor via command-line to bypass the fake flags and get the final fragment
        binary = next(inner.rglob("canon_integrity"), None)
        if binary is None:
            raise SystemExit("canon_integrity missing")
        binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
        proc = subprocess.run(
            [str(binary), "--verify", token, "--route", route_anchor],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode != 0:
            raise SystemExit(f"canon_integrity rejected token/route, exit={proc.returncode}")

        # Parse the second fragment from the binary's output
        output = proc.stdout + proc.stderr
        m = re.search(r"part 2:([A-Za-z0-9_$]+_18000_Per_D0ll4R\$\})", output)
        if not m:
            raise SystemExit("final fragment not found in verifier output")
        part2 = m.group(1)

    # Combine the parts to form the final complete flag
    return part1 + part2


def main() -> int:
    here = Path(__file__).resolve().parents[1]
    bmp = Path(sys.argv[1]) if len(sys.argv) > 1 else here / "artifacts" / "res.bmp"
    flag = solve(bmp)
    print(flag)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

