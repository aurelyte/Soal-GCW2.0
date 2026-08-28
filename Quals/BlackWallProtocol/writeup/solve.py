import base64
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SEVENZ = bytes.fromhex("377abcaf271c")
BDL = bytes.fromhex("42444c211337")


def run(cmd, cwd=None, text=True):
    return subprocess.check_output(cmd, cwd=cwd, text=text, stderr=subprocess.STDOUT)


def inode_from_fls(output: str, needle: str) -> int:
    for line in output.splitlines():
        if needle in line:
            left = line.split(":", 1)[0]
            nums = re.findall(r"\d+", left)
            if nums:
                return int(nums[-1])
    raise SystemExit(f"could not find inode for {needle}")


def fnv1a(buf: bytes) -> int:
    h = 0x811C9DC5
    for b in buf:
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def rol(value: int, count: int) -> int:
    count &= 31
    return ((value << count) | (value >> (32 - count))) & 0xFFFFFFFF if count else value & 0xFFFFFFFF


def ror(value: int, count: int) -> int:
    count &= 31
    return ((value >> count) | (value << (32 - count))) & 0xFFFFFFFF if count else value & 0xFFFFFFFF


def run_tape(seed: int) -> int:
    tape = [
        (0, 0x9E3779B9),
        (3, 0x7F4A7C15),
        (1, 0x4B1D2077),
        (2, 0x13371337),
        (0, 0x271C0FFE),
        (3, 0xC0DEF00D),
        (2, 0x0B16B00B),
        (1, 0x5A17C0DE),
    ]
    for op, imm in tape:
        if op & 3 == 0:
            seed = rol(seed ^ imm, imm & 31)
        elif op & 3 == 1:
            seed = ror((seed + (imm ^ 0xA5A5A5A5)) & 0xFFFFFFFF, (imm >> 8) & 31)
        elif op & 3 == 2:
            seed = (seed * 0x045D9F3B + imm) & 0xFFFFFFFF
        else:
            seed ^= rol(fnv1a(imm.to_bytes(4, "little")), (imm >> 16) & 31)
            seed &= 0xFFFFFFFF
    return seed


def stream(seed: int):
    while True:
        seed ^= (seed << 13) & 0xFFFFFFFF
        seed ^= (seed >> 17) & 0xFFFFFFFF
        seed ^= (seed << 5) & 0xFFFFFFFF
        seed &= 0xFFFFFFFF
        yield (seed ^ ror(seed, 11) ^ 0xC3) & 0xFF


def decrypt_tail(key_material: bytes) -> str:
    # Simulates the execution of the stripped ELF relay to get the final flag part.
    # Uses the environment BLACKWALL_ACTIVE=1 and the expected alt_cunningham.key path.
    sealed = bytes([
        0x4F, 0xC3, 0x10, 0xE5, 0x88, 0x34, 0x88, 0x8B,
        0x3D, 0x1E, 0x19, 0xE2, 0x12, 0x5E, 0xB2, 0x25,
        0x24, 0x53, 0x61, 0xA7, 0xCD, 0x59, 0x2C, 0x4F,
        0xB2, 0xC8, 0x21, 0xD3, 0xE4, 0x3A, 0x3F,
    ])
    perm = [
        17, 3, 26, 8, 22, 0, 14, 30, 5, 19, 11, 28, 1, 24, 9, 16,
        6, 21, 12, 27, 2, 25, 7, 18, 10, 29, 4, 23, 13, 20, 15,
    ]
    key_path = b"/home/faraday/.ghost/alt_cunningham.key"
    seed = 0x4B1D2077 ^ fnv1a(key_material) ^ fnv1a(b"BLACKWALL_ACTIVE=1") ^ rol(fnv1a(key_path), 7)
    seed = run_tape(seed & 0xFFFFFFFF)
    ks = stream(seed)
    mixed = bytes(b ^ next(ks) for b in sealed)
    out = bytearray(len(mixed))
    for idx, pos in enumerate(perm):
        out[pos] = mixed[idx]
    return out.decode()


def strip_label(value: str, label: str) -> str:
    if not value.startswith(label):
        raise SystemExit(f"unexpected fragment label: {value!r}")
    return value[len(label):]


def main():
    img = Path(sys.argv[1] if len(sys.argv) > 1 else "ev.img")
    if not img.exists():
        raise SystemExit(f"missing image: {img}")
    for tool in ("fls", "icat", "7z"):
        if shutil.which(tool) is None:
            raise SystemExit(f"missing required tool: {tool}")

    # 1. Disk Layout And Hidden FAT12
    # Find the hidden FAT12 filesystem offset by searching for the FAT12 marker.
    # The FAT boot sector begins 0x36 bytes before the marker string.
    data = img.read_bytes()
    marker = data.find(b"FAT12")
    if marker < 0:
        raise SystemExit("FAT12 marker not found")
    fat_sector = (marker - 0x36) // 512

    # Use fls to list all files (and deleted files) in the hidden FAT12 volume
    # Find the inodes for the bdl archive and the deleted flag fragment (_HARD00.TMP)
    fls_all = run(["fls", "-f", "fat", "-o", str(fat_sector), "-pr", str(img)])
    fls_deleted = run(["fls", "-f", "fat", "-o", str(fat_sector), "-dpr", str(img)])
    bdl_inode = inode_from_fls(fls_all, "braindance_session.bdl")
    shard_inode = inode_from_fls(fls_deleted, "_HARD00.TMP")

    # Extract the deleted first fragment using icat with the _HARD00.TMP inode
    first_display = run(["icat", "-f", "fat", "-o", str(fat_sector), str(img), str(shard_inode)]).strip()
    first = strip_label(first_display, "part 1:")

    with tempfile.TemporaryDirectory(prefix="blackwall_solve.") as tmp:
        work = Path(tmp)

        # 2. Repair The BDL Archive
        # Extract the corrupted braindance_session.bdl archive
        # Replace the first 6 magic bytes from BDL magic back to standard 7z magic and extract
        bdl_path = work / "braindance_session.bdl"
        fixed = work / "braindance_session.7z"
        bdl_path.write_bytes(run(["icat", "-f", "fat", "-o", str(fat_sector), str(img), str(bdl_inode)], text=False))
        bdl = bdl_path.read_bytes()
        if not bdl.startswith(BDL):
            raise SystemExit("BDL magic mismatch")
        fixed.write_bytes(SEVENZ + bdl[len(SEVENZ):])
        extract = work / "extracted"
        run(["7z", "x", "-y", str(fixed), f"-o{extract}"])

        # Decode Memory Payload
        # Parse the synthetic Windows memory dump (MEMORY.DMP)
        # Find the hidden taskhost.exe process (PID=1888) and get its PPID and THREADS to form the decryption key
        mem = (extract / "mem" / "MEMORY.DMP").read_bytes()
        ppid = int(re.search(rb"PID=1888 PPID=(\d+) THREADS=", mem).group(1))
        threads = int(re.search(rb"PID=1888 PPID=\d+ THREADS=(\d+) NAME=taskhost.exe", mem).group(1))
        key = str(ppid * threads).encode()

        # Extract the base64-encoded payload chunks from the VAD_DUMP slots in the memory dump
        # Reassemble, base64-decode, and decrypt using the PPID * THREADS key
        hits = re.findall(rb"VAD_DUMP pid=1888 .*?slot=(\d+)/(\d+) .*? data=([A-Za-z0-9+/=]+)", mem)
        parts = {int(slot): chunk.decode() for slot, _, chunk in hits}
        total = int(hits[0][1])
        b64 = "".join(parts[i] for i in range(total))
        ct = base64.b64decode(b64)
        middle_display = bytes(b ^ key[i % len(key)] for i, b in enumerate(ct)).decode()
        middle = strip_label(middle_display, "part 2:")

        # 3. Recover And Execute The Relay
        # Read the alt_cunningham.key.part key material from the archive
        # Pass it to decrypt_tail to simulate the stripped ELF relay execution with correct environment variables
        key_material = (extract / "keys" / "alt_cunningham.key.part").read_bytes()
        tail_display = decrypt_tail(key_material)
        tail = strip_label(tail_display, "part 3:")

    # Concatenate the three parts to form the final flag
    flag = first + middle + tail
    print(flag)


if __name__ == "__main__":
    main()

