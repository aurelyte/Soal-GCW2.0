---
title: "Blackwall Protocol"
ctf: "GCW 2.0 Quals"
difficulty: "Medium"
flag_format: "GCW{...}"
author: zennova
---

# Blackwall Protocol

## Summary

The challenge is a single chained forensic/reversing artifact. The solve path is
disk image analysis -> hidden FAT12 filesystem -> repaired corrupted 7z archive
-> synthetic Windows memory dump -> hidden process payload -> stripped ELF relay
-> final flag.

The important pivots are the hidden FAT12 volume in unallocated space, the BDL
archive with only the 7z header bytes damaged, the `pslist`/`psscan` mismatch
for `taskhost.exe`, and the relay gate requiring `BLACKWALL_ACTIVE=1` plus
Faraday's Alt Cunningham key path.

## Challenge Detail

Faraday was running quiet jobs near the Blackwall when an Arasaka response team
burned the relay and seized the field machine. NetWatch recovered one damaged
disk image from the scene. The visible partition looks routine, but the timeline
does not line up with the access logs, and several records mention a quarantined
Old Net volume that should not exist.

Recover what Faraday tried to hide before the relay went dark.

Artifact:

```text
ev.img
```

SHA-256:

```text
47b13c398b131e3dd3d01e668cb93a9103d85908eadb346184cf1e5964834619
```

Useful tools:

```text
fdisk, mmls, fls, icat, fsstat, grep, xxd, 7z, strings, readelf, bwrap, python3
```

## Solution

### Step 1: Disk Layout And Hidden FAT12

The MBR has a valid ext4 partition at LBA `2048`, but the visible filesystem
contains hints that the table is incomplete. `mmls` shows only the listed Linux
partition and unallocated space after it.

```bash
IMG=ev.img
sha256sum "$IMG"
```

Output:
```text
47b13c398b131e3dd3d01e668cb93a9103d85908eadb346184cf1e5964834619  ev.img
```

```bash
fdisk -l "$IMG"
```

Output:
```text
Disk ev.img: 80 MiB, 83886080 bytes, 163840 sectors
Units: sectors of 1 * 512 = 512 bytes
Sector size (logical/physical): 512 bytes / 512 bytes
I/O size (minimum/optimal): 512 bytes / 512 bytes
Disklabel type: dos
Disk identifier: 0x00000000

Device  Boot  Start    End Sectors Size Id Type
ev.img1        2048 100351   98304  48M 83 Linux
ev.img2      122880 122880       0   0B  0 Empty
```

```bash
mmls "$IMG"
```

Output:
```text
DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000002047   0000002048   Unallocated
002:  000:000   0000002048   0000100351   0000098304   Linux (0x83)
003:  -------   0000100352   0000163839   0000063488   Unallocated
```

```bash
fls -o 2048 -pr "$IMG"
```

Output:
```text
d/d 11:	lost+found
d/d 13:	logs
r/r 19:	logs/arasaka_endpoint.log
r/r 20:	logs/timeline_hint.txt
r/r 21:	logs/netwatch_collector.log
r/r 22:	logs/endpoint_prefetch.csv
d/d 14:	quarantine
r/r 23:	quarantine/dead_end.txt
d/d 15:	evidence
r/r 24:	evidence/carve_notes.txt
r/r 25:	evidence/operator_chat.log
d/d 16:	cache
r/r 26:	cache/shader.idx
r/r 27:	cache/moonbase_route.cache
d/d 17:	tickets
r/r 28:	tickets/NW-2077-1012.txt
r/r 18:	README.txt
V/V 12289:	$OrphanFiles
```

```bash
icat -o 2048 "$IMG" 20
```

Output:
```text
Some FAT entries claim 2077. Compare deleted entries and raw allocation order before trusting them.
Look past the listed partition. The Old Net liked small filesystems.
```

```bash
icat -o 2048 "$IMG" 21
```

Output:
```text
2077-10-12T02:59:11Z collector queued moonbase paste for review.
2077-10-12T03:00:41Z collector rejected payload GCW{moonbase_route_was_a_lure}.
2077-10-12T03:04:56Z collector lost process-list coherence during taskhost spawn.
```

The ext4 hints mention an Old Net filesystem. Search for a FAT12 marker:

```bash
grep -aob FAT12 "$IMG"
```

Output:
```text
62914614:FAT12
```

The marker is at byte `62914614`. The FAT boot sector begins `0x36` bytes
before the marker, so the hidden FAT12 filesystem starts at byte `62914560`,
sector `122880`.

```bash
FAT_SECTOR=122880
fsstat -f fat -o "$FAT_SECTOR" "$IMG" | head -n 15
```

Output:
```text
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: FAT12

OEM Name: mkfs.fat
Volume ID: 0x900308c5
Volume Label (Boot Sector): OLDNET     
Volume Label (Root Directory): OLDNET     
File System Type Label: FAT12   

Sectors before file system: 0

File System Layout (in sectors)
Total Range: 0 - 16383
* Reserved: 0 - 3
```

```bash
fls -f fat -o "$FAT_SECTOR" -pr "$IMG"
```

Output:
```text
r/r 3:	OLDNET      (Volume Label Entry)
r/r 4:	README.TXT
r/r 5:	FLAG_A.TXT
r/r 6:	FLAG_B.TXT
r/r 7:	NETWATCH.LOG
r/r 8:	LORE.TXT
r/r 9:	SESSION.LOG
r/r 10:	ICELOG.DAT
r/r 11:	FLAG_C.TXT
r/r 12:	ARCHIVE.IDX
r/r 13:	PAYLOAD.B64
r/r 14:	README2.TXT
r/r 17:	braindance_session.bdl
d/d * 18:	_RASED
r/r * 5701:	_RASED/_HARD00.TMP
r/r * 5702:	_RASED/_OUTE.TXT
r/r * 5703:	_RASED/_HARD01.TMP
r/r * 5704:	_RASED/_HARD02.TMP
r/r * 5705:	_RASED/_EY5276.TXT
r/r * 5706:	_RASED/_IKOSHI.TXT
v/v 261699:	$MBR
v/v 261700:	$FAT1
v/v 261701:	$FAT2
V/V 261702:	$OrphanFiles
```

```bash
fls -f fat -o "$FAT_SECTOR" -dpr "$IMG"
```

Output:
```text
d/d * 18:	_RASED
r/r * 5701:	_RASED/_HARD00.TMP
r/r * 5702:	_RASED/_OUTE.TXT
r/r * 5703:	_RASED/_HARD01.TMP
r/r * 5704:	_RASED/_HARD02.TMP
r/r * 5705:	_RASED/_EY5276.TXT
r/r * 5706:	_RASED/_IKOSHI.TXT
```

Recover the deleted first fragment from the deleted FAT entry:

```bash
icat -f fat -o "$FAT_SECTOR" "$IMG" 5701
```

Output:

```text
part 1:GCW{50rry_
```

### Step 2: Repair The BDL Archive And Decode Memory Payload

The FAT12 volume contains `braindance_session.bdl`. The file is a 7z archive
with only the first six magic bytes changed to `42 44 4c 21 13 37`.

```bash
WORK=/tmp/blackwall-solve
mkdir -p "$WORK"
icat -f fat -o "$FAT_SECTOR" "$IMG" 17 > "$WORK/braindance_session.bdl"
xxd -l 16 "$WORK/braindance_session.bdl"
```

Output:
```text
00000000: 4244 4c21 1337 0004 e0f4 2e01 382a 0200  BDL!.7......8*..
```

```bash
cp "$WORK/braindance_session.bdl" "$WORK/braindance_session.7z"
printf '\x37\x7a\xbc\xaf\x27\x1c' | dd of="$WORK/braindance_session.7z" bs=1 count=6 conv=notrunc status=none
7z x -y -o"$WORK/extracted" "$WORK/braindance_session.7z"
```

Output:
```text
7-Zip 26.02 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-06-25
 64-bit locale=en_US.UTF-8 Threads:16 OPEN_MAX:1048576, ASM

Scanning the drive for archives:
  0M Scan /tmp/blackwall-solve/                                                                                             1 file, 141948 bytes (139 KiB)

Extracting archive: /tmp/blackwall-solve/braindance_session.7z
--
Path = /tmp/blackwall-solve/braindance_session.7z
Type = 7z
Physical Size = 141948
Headers Size = 1011
Method = LZMA2:48m LZMA:20 BCJ2
Solid = +
Blocks = 2

  0%            Everything is Ok

Folders: 14
Files: 29
Size:       33868658
Compressed: 141948
```

Inside the archive, `mem/MEMORY.DMP` shows rootkit-style process hiding.
`taskhost.exe` PID `1888` appears in pool scan evidence but not in the active
process list. The live hidden process has PPID `772` and `13` threads.

The payload is split across noisy VAD records:

```bash
MEM="$WORK/extracted/mem/MEMORY.DMP"
strings -a "$MEM" | grep 'PID=1888'
```

Output:
```text
PID=1888 PPID=772 THREADS=13 NAME=taskhost.exe LINKED=0 HIDDEN=1
PSTREE_CANDIDATE PID=1888 PPID=772 THREADS=13 NAME=taskhost.exe NOTE=unlinked live relay; parent is still services.exe
THREAD_TABLE taskhost.exe PID=1888 TID=1889 INDEX=00 START=0x000001b7`42000000 STATE=Running WAIT=UserRequest
THREAD_TABLE taskhost.exe PID=1888 TID=1890 INDEX=01 START=0x000001b7`42019000 STATE=Waiting WAIT=WrQueue
THREAD_TABLE taskhost.exe PID=1888 TID=1891 INDEX=02 START=0x000001b7`42029000 STATE=Waiting WAIT=UserRequest
THREAD_TABLE taskhost.exe PID=1888 TID=1892 INDEX=03 START=0xfffff806`13ac1337 STATE=Waiting WAIT=Executive
THREAD_TABLE taskhost.exe PID=1888 TID=1893 INDEX=04 START=0x000001b7`42049000 STATE=Waiting WAIT=WrQueue
THREAD_TABLE taskhost.exe PID=1888 TID=1894 INDEX=05 START=0x000001b7`42059000 STATE=Waiting WAIT=UserRequest
THREAD_TABLE taskhost.exe PID=1888 TID=1895 INDEX=06 START=0x000001b7`42069000 STATE=Waiting WAIT=DelayExecution
THREAD_TABLE taskhost.exe PID=1888 TID=1896 INDEX=07 START=0x000001b7`42079000 STATE=Waiting WAIT=WrQueue
THREAD_TABLE taskhost.exe PID=1888 TID=1897 INDEX=08 START=0xfffff806`13ac1337 STATE=Waiting WAIT=Executive
THREAD_TABLE taskhost.exe PID=1888 TID=1898 INDEX=09 START=0x000001b7`42099000 STATE=Waiting WAIT=DelayExecution
THREAD_TABLE taskhost.exe PID=1888 TID=1899 INDEX=10 START=0x000001b7`420a9000 STATE=Waiting WAIT=WrQueue
THREAD_TABLE taskhost.exe PID=1888 TID=1900 INDEX=11 START=0x000001b7`420b9000 STATE=Waiting WAIT=UserRequest
THREAD_TABLE taskhost.exe PID=1888 TID=1901 INDEX=12 START=0x000001b7`420c9000 STATE=Waiting WAIT=DelayExecution
HANDLE_TABLE taskhost.exe PID=1888 File C:\Users\Faraday\AppData\Roaming\Arasaka\Cache\d3dcompiler_47.cache
HANDLE_TABLE taskhost.exe PID=1888 Key HKCU\Software\Arasaka\Blackwall\Session
MALFIND_VAD PID=1888 NAME=taskhost.exe BASE=0x000001b742000000 PROTECT=PAGE_EXECUTE_READWRITE TAG=VadS SCORE=0.97 PRIVATE=1
CMDLINE PID=1888 taskhost.exe /Embedding /session=BLACKWALL_RELAY /mode=shim
ENV PID=1888 USERPROFILE=C:\Users\Faraday BLACKWALL_ACTIVE=1 TEMP=C:\Users\Faraday\AppData\Local\Temp
```

```bash
strings -a "$MEM" | grep 'THREAD_TABLE taskhost.exe'
```

Output:
```text
THREAD_TABLE taskhost.exe PID=1888 TID=1889 INDEX=00 START=0x000001b7`42000000 STATE=Running WAIT=UserRequest
THREAD_TABLE taskhost.exe PID=1888 TID=1890 INDEX=01 START=0x000001b7`42019000 STATE=Waiting WAIT=WrQueue
THREAD_TABLE taskhost.exe PID=1888 TID=1891 INDEX=02 START=0x000001b7`42029000 STATE=Waiting WAIT=UserRequest
THREAD_TABLE taskhost.exe PID=1888 TID=1892 INDEX=03 START=0xfffff806`13ac1337 STATE=Waiting WAIT=Executive
THREAD_TABLE taskhost.exe PID=1888 TID=1893 INDEX=04 START=0x000001b7`42049000 STATE=Waiting WAIT=WrQueue
THREAD_TABLE taskhost.exe PID=1888 TID=1894 INDEX=05 START=0x000001b7`42059000 STATE=Waiting WAIT=UserRequest
THREAD_TABLE taskhost.exe PID=1888 TID=1895 INDEX=06 START=0x000001b7`42069000 STATE=Waiting WAIT=DelayExecution
THREAD_TABLE taskhost.exe PID=1888 TID=1896 INDEX=07 START=0x000001b7`42079000 STATE=Waiting WAIT=WrQueue
THREAD_TABLE taskhost.exe PID=1888 TID=1897 INDEX=08 START=0xfffff806`13ac1337 STATE=Waiting WAIT=Executive
THREAD_TABLE taskhost.exe PID=1888 TID=1898 INDEX=09 START=0x000001b7`42099000 STATE=Waiting WAIT=DelayExecution
THREAD_TABLE taskhost.exe PID=1888 TID=1899 INDEX=10 START=0x000001b7`420a9000 STATE=Waiting WAIT=WrQueue
THREAD_TABLE taskhost.exe PID=1888 TID=1900 INDEX=11 START=0x000001b7`420b9000 STATE=Waiting WAIT=UserRequest
THREAD_TABLE taskhost.exe PID=1888 TID=1901 INDEX=12 START=0x000001b7`420c9000 STATE=Waiting WAIT=DelayExecution
```

```bash
strings -a "$MEM" | grep 'VAD_DUMP pid=1888'
```

Output:
```text
VAD_DUMP pid=1888 base=0x000001b742000000 tag=VadS slot=02/04 entropy=7.5 data=lvRwBpU
VAD_DUMP pid=1888 base=0x000001b742000000 tag=VadS slot=00/04 entropy=7.3 data=QVFCRxY
VAD_DUMP pid=1888 base=0x000001b742000000 tag=VadS slot=03/04 entropy=7.6 data=gBFX1Ju
VAD_DUMP pid=1888 base=0x000001b742000000 tag=VadS slot=01/04 entropy=7.4 data=DCkdaRV
```

Reassemble the `VAD_DUMP pid=1888` slots in order, Base64-decode them, then XOR
with decimal key `772 * 13 = 10036`.

```bash
python3 - <<'PY'
import base64, re
from pathlib import Path

mem = Path("/tmp/blackwall-solve/extracted/mem/MEMORY.DMP").read_bytes()
ppid = int(re.search(rb"PID=1888 PPID=(\d+) THREADS=", mem).group(1))
threads = int(re.search(rb"PID=1888 PPID=\d+ THREADS=(\d+) NAME=taskhost.exe", mem).group(1))
parts = {
    int(slot): chunk.decode()
    for slot, total, chunk in re.findall(
        rb"VAD_DUMP pid=1888 .*?slot=(\d+)/(\d+) .*? data=([A-Za-z0-9+/=]+)",
        mem,
    )
}
b64 = "".join(parts[i] for i in sorted(parts))
key = str(ppid * threads).encode()
ct = base64.b64decode(b64)
print(bytes(b ^ key[i % len(key)] for i, b in enumerate(ct)).decode())
PY
```

Output:

```text
part 2:wish_w3_c0uld_
```

### Step 3: Recover And Execute The Relay

The memory handles and prefetch evidence point to the dropped relay:

```text
Recovered/AppData/Roaming/Arasaka/Cache/d3dcompiler_47.cache
```

The binary is a stripped Linux ELF with fake `BWPK`/UPX markers. Direct
execution reaches fake flags unless the expected environment and key path exist.

```bash
RELAY="$WORK/extracted/Recovered/AppData/Roaming/Arasaka/Cache/d3dcompiler_47.cache"
file "$RELAY"
```

Output:
```text
/tmp/blackwall-solve/extracted/Recovered/AppData/Roaming/Arasaka/Cache/d3dcompiler_47.cache: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=a77201ed68231834d0cb47f10504e654377e4bc0, stripped
```

```bash
strings -a "$RELAY" | grep -E 'BWPK|UPX|GCW|BLACKWALL|part 3'
```

Output:
```text
BWPK
UPX?
UPX0
UPX1
BLACKWALL_RELAY_STUB
```

```bash
chmod +x "$RELAY"
"$RELAY"
```

Output:
```text
GCW{you_got_flatlined}
```

```bash
BLACKWALL_ACTIVE=0 "$RELAY"
```

Output:
```text
GCW{Wrong_Subnet_Choom}
```

Set up the required key path without writing to the real `/home`:

```bash
mkdir -p "$WORK/fakeroot/home/faraday/.ghost"
cp "$WORK/extracted/keys/alt_cunningham.key.part" \
  "$WORK/fakeroot/home/faraday/.ghost/alt_cunningham.key"

bwrap \
  --ro-bind / / \
  --bind "$WORK/fakeroot/home" /home \
  --dev-bind /dev /dev \
  --proc /proc \
  --setenv BLACKWALL_ACTIVE 1 \
  "$RELAY"
```

Output:

```text
part 3:g0_70_7h3_m00n_70g37h3r}
```

### Step 4: Complete Solve Script

A complete reproducible solver is included in:

```text
writeup/solve.py
```

Run it from the project root:

```bash
python3 writeup/solve.py artifacts/ev.img
```

Output:

```text
GCW{50rry_wish_w3_c0uld_g0_70_7h3_m00n_70g37h3r}
```

## Flag

```text
GCW{50rry_wish_w3_c0uld_g0_70_7h3_m00n_70g37h3r}
```

