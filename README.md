

<p align="center">
<img src="assets/last_writes.png" width="128" height="128" alt="Last Writes Logo">
<br>
</p>

# Last Writes - For file salvation. 

A free, open-source (**GPLv3+**) cross-platform (**Linux & Windows**) low-level disk access data recovery program built from scratch in **C++20** (with a **GTK 4** desktop GUI on Linux and a **zero-dependency native Win32** desktop GUI on Windows). 

## Key Features

- **Strictly Read-Only Low-Level Disk Access**:
  - **Linux**: Direct read-only raw access to `/dev/sd*`, `/dev/nvme*`, `/dev/loop*`, `/dev/mapper/*` (including decrypted VeraCrypt/dm-crypt volumes), and `.img`/`.dd`/`.raw` disk images via 64-bit `pread64` and `BLKGETSIZE64`.
  - **Windows**: Direct read-only raw access to `\\.\PhysicalDriveN`, logical volumes (`\\.\C:`, etc.), and disk images via `CreateFileW`, `IOCTL_DISK_GET_LENGTH_INFO`, and sector-aligned bounce reads.
  - Automatic **GPT & MBR partition table** scanning when opening a whole disk.
  - Built-in safety check blocking accidental recovery back onto the same physical drive/partition being recovered.
  - Automatically restores invoking user ownership (`SUDO_UID`/`SUDO_GID`) on recovered files and saved scan sessions when run via `sudo`/`pkexec` on Linux.
- **Deep Ext4 Recovery (Full Paths & Multi-Extent Trees)**:
  - Parses 32-bit/64-bit ext4 superblocks, block group descriptors (including `META_BG` resized partitions), 128/256-byte inodes, arbitrary-depth extent trees, legacy direct/indirect pointers, and inline data.
  - Harvests **directory slack space** (swallowed deleted entries) and **JBD2 Journal (inode 8)** pre-deletion inode snapshots, historical recycled inodes, and directory blocks to reconstruct full folder trees and filenames.
  - **Ghost extent slot recovery**, **`ee_len == 0` delta-length reconstruction**, and **orphan `0xF30A` extent leaf stitching** for large multi-leaf deleted files.
  - Full block-bitmap integrity checking — accurately flags `Good`, `Incomplete (X / Y GB)`, or `Overwritten (N blks, P%)`.
- **Native NTFS, exFAT & FAT32 Recovery**:
  - **NTFS**: Primary + backup boot sector detection, USA fixup validation, fragmented `$MFT` walking, `$Bitmap` exact cluster overwrite verification, resident & non-resident compressed data run decoding, multi-record extension `$DATA` merging, and full UTF-16LE → UTF-8 directory path reconstruction.
  - **exFAT**: Primary + backup VBR detection, exact non-4K `ClusterHeapOffset` alignment, Allocation Bitmap (`0x81`) overwrite checking, recursive live & deleted (`0x05`/`0x40`/`0x41`) directory entry recovery, contiguous `NoFatChain` + FAT chain decoding, and full path reconstruction.
  - **FAT32**: Primary + backup VBR detection, recursive live & deleted (`0xE5`) Long File Name (LFN) & 8.3 entry reconstruction, FAT chain / contiguous recovery, and FAT overwrite checking.
- **Bad-Sector Error Tolerance & Built-In Drive Imager**:
  - Adaptive 4 MiB fast reads that automatically fall back to your configurable **Skip-Size Slider** (`512 B`, `4 KB`, `64 KB`, `256 KB`, `1 MB`, `4 MB`) and retry count on hardware I/O errors — zero-filling only unreadable spans so file offsets remain intact and scans never abort on bad sectors.
  - **Clone Drive to Image (`.img`)** lets you safely image a failing drive once with bad-sector skipping and scan the image offline.
- **Arbitrary-Size Raw File Recognition (Bytes to Terabytes)**:
  - Full 64-bit streaming raw file carver (works on ext4 unallocated blocks as well as raw/NTFS/exFAT/FAT/decrypted volumes at 512-byte sector granularity).
  - Container-aware 64-bit exact size parsers (ISO BMFF `largesize` MP4/MOV, 64-bit EBML VINT MKV/WebM, 7-Zip 64-bit headers, GNU base-256 TAR, ZIP64, OpenDML >4 GB AVI, ISO 9660, SQLite 3, QCOW2, PNG, JPEG, PDF, GIF, OGG, ELF32/64, and more).
  - Identifies **extensionless files** (ELF binaries, `#!` scripts, PEM keys, JSON/XML, UTF-8/ASCII plain text).
  - Constant ~4 MiB streaming recovery buffer — recovers multi-GB to multi-TB files with minimal RAM.
- **Responsive Cross-Platform Desktop GUI (GTK 4 on Linux, Native Win32 on Windows)**:
  - Live file propagation & live item counting into the tree during scanning and when loading existing files.
  - Live search & category filtering (works both during and after scanning, including searching by inode number) plus quick smart filters (*Good integrity only*, *Large files ≥ 100 MB*, *Extensionless only*).
  - Clickable column headers (**Name**, **Size**, **Inode**, **Type**, **Source**, **Status**, **Date**) with live ascending/descending sorting that keeps expanded folders open.
  - Collapsible tabbed **Inspector** (**Image & Text Preview** + **64-bit Hex View** with `Start`, `Prev 4 KB`, `Next 4 KB`, `Tail`, and jump-to-offset for inspecting multi-GB/TB files instantly).
  - **Save Results / Load Results (`.lwscan` / `.oerscan`)** and **CSV report export** so long scans never need to be re-run.

> **Note:** The `Good` status can have false positives. It indicates that a deleted file's blocks/clusters are currently marked unallocated in the filesystem bitmap, not that the underlying bytes are guaranteed intact — for example, blocks may have been overwritten by another file that was later deleted, zeroed by SSD `TRIM`, or belong to a fragmented deleted FAT32/exFAT or raw-carved file. Use the built-in **Inspector** (**Preview** and **64-bit Hex View**) to verify file contents before recovering.

## Building on Linux (Ubuntu / Debian)

```bash
sudo apt-get install cmake g++ pkg-config libgtk-4-dev
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure
```

## Building on Windows (Visual Studio / MSVC — Zero External Dependencies)

No third-party libraries, MSYS2, or bundled DLLs are required on Windows. Using **Visual Studio 2022** (with C++ Desktop Development & CMake):

```powershell
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

This produces standalone single-file Windows executables with **zero external `.dll` dependencies**:
- `build\Release\last-writes.exe` — Native Win32 GUI (run as **Administrator** or click the built-in **Admin...** button for raw `\\.\PhysicalDriveN` access, or run normally to scan `.img`/`.dd` disk images).
- `build\Release\last-writes-cli.exe` — Command-line recovery & diagnostic tool.

## Running on Linux

```bash
# GUI (with raw /dev/* access — recovered files are automatically owned by your user):
sudo -E ./build/last-writes

# GUI (disk image files only, no root required):
./build/last-writes

# CLI:
./build/last-writes-cli --list-devices
sudo ./build/last-writes-cli /dev/nvme0n1p5 --save-scan scan.lwscan
sudo ./build/last-writes-cli /dev/nvme0n1p5 --inspect-inode 31355116
```

> [!NOTE]
> **Transparency Note:** Last Writes was designed, directed, and tested with AI-assisted code generation, and verified against real drives and disk images. Always open and test your recovered files (especially large media or archives) before deleting backups or relying on them.


## License & Trademark

Licensed under the **GNU General Public License v3.0 or later (GPLv3+)**. See [LICENSE](LICENSE) and [TRADEMARK.md](TRADEMARK.md).

## Support

If Last Writes helped you recover something important and you'd like to support development, you can [buy me a coffee](https://buymeacoffee.com/dahltools).
<p align="center">
  <a href="https://buymeacoffee.com/dahltools" target="_blank">
    <img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me A Coffee" width="160">
  </a>
</p>
