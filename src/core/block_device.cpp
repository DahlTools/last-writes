// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/block_device.hpp"
#include "core/endian_utils.hpp"

#include <algorithm>
#include <cstring>

namespace oer {

std::string DeviceInfo::display_label() const {
    std::string s = path;
    if (size_bytes > 0) {
        s += "  (" + format_bytes(size_bytes) + ")";
    }
    if (!fs_type.empty()) {
        s += "  [" + fs_type + "]";
    }
    if (!volume_label.empty()) {
        s += "  \"" + volume_label + "\"";
    }
    if (!model.empty() && !is_partition) {
        s += "  - " + model;
    }
    if (!mount_point.empty()) {
        s += "  (mounted: " + mount_point + ")";
    }
    if (permission_denied) {
#ifdef _WIN32
        s += "  [Admin required]";
#else
        s += "  [root required]";
#endif
    }
    return s;
}

bool BlockDevice::read_exact(uint64_t offset, void* buffer, size_t length) const {
    if (length == 0) return true;
    auto* out = static_cast<uint8_t*>(buffer);
    size_t total = 0;
    while (total < length) {
        size_t n = read_at(offset + total, out + total, length - total);
        if (n == 0) return false;
        total += n;
    }
    return true;
}

size_t BlockDevice::read_tolerant(uint64_t offset,
                                  void* buffer,
                                  size_t length,
                                  const ReadToleranceOptions& opts,
                                  ReadErrorStats* stats_out,
                                  const std::atomic<bool>* cancel_flag) const {
    if (!buffer || length == 0 || offset >= size()) return 0;
    size_t expected = static_cast<size_t>(std::min<uint64_t>(length, size() - offset));
    auto* dst = static_cast<uint8_t*>(buffer);

    // Fast path: healthy drives complete the full 4 MiB read in a single call with zero overhead.
    size_t got = read_at(offset, dst, expected);
    if (got == expected) return expected;

    if (!opts.enabled) {
        if (got < expected) {
            std::memset(dst + got, 0, expected - got);
            if (stats_out) {
                ++stats_out->bad_regions;
                stats_out->unreadable_bytes += (expected - got);
            }
        }
        return expected;
    }

    // Error-tolerant fallback: preserve bytes [0..got), then step through [got..expected)
    // using the configured skip granularity so a single bad 512 B sector never ruins a 4 MiB chunk!
    uint32_t base_sector = std::max<uint32_t>(512, sector_size());
    size_t step = std::max<size_t>(base_sector, opts.skip_size_bytes);
    size_t pos = got;

    while (pos < expected) {
        if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
            return pos;
        }

        size_t rem = expected - pos;
        // First try reading a sub-block of `step` bytes (with optional retries)
        size_t sub = std::min(step, rem);
        size_t n = 0;
        for (uint32_t attempt = 0; attempt <= opts.retries; ++attempt) {
            n = read_at(offset + pos, dst + pos, sub);
            if (n > 0) break;
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
                return pos;
            }
        }

        if (n > 0) {
            pos += n;
            // If `n == sub` and we have a larger healthy tail remaining, try fast-reading the rest!
            if (n == sub && pos < expected && (pos % step == 0)) {
                size_t tail = read_at(offset + pos, dst + pos, expected - pos);
                if (tail == expected - pos) {
                    return expected;
                }
                pos += tail;
            }
        } else {
            // Unreadable bad sector / damaged region: zero-fill exact `sub` bytes to preserve offsets
            std::memset(dst + pos, 0, sub);
            if (stats_out) {
                ++stats_out->bad_regions;
                stats_out->unreadable_bytes += sub;
            }
            pos += sub;
        }
    }

    return expected;
}

SliceBlockDevice::SliceBlockDevice(std::shared_ptr<BlockDevice> parent,
                                   uint64_t base_offset,
                                   uint64_t slice_size,
                                   std::string label)
    : parent_(std::move(parent)),
      base_offset_(base_offset),
      slice_size_(slice_size),
      label_(std::move(label)) {}

size_t SliceBlockDevice::read_at(uint64_t offset, void* buffer, size_t length) const {
    if (!parent_ || offset >= slice_size_ || length == 0) return 0;
    uint64_t avail = slice_size_ - offset;
    size_t to_read = static_cast<size_t>(std::min<uint64_t>(length, avail));
    return parent_->read_at(base_offset_ + offset, buffer, to_read);
}

bool probe_ext4_superblock(const BlockDevice& dev, uint64_t offset, std::string* volume_label_out) {
    uint8_t sb[1024];
    if (!dev.read_exact(offset + 1024, sb, sizeof(sb))) {
        return false;
    }
    uint16_t magic = read_le16(sb + 0x38);
    if (magic != 0xEF53) {
        return false;
    }
    uint32_t log_block_size = read_le32(sb + 0x18);
    if (log_block_size > 6) {
        return false; // Sanity check (1K..64K)
    }
    if (volume_label_out) {
        char lbl[17];
        std::memcpy(lbl, sb + 0x78, 16);
        lbl[16] = '\0';
        std::string s(lbl);
        while (!s.empty() && (s.back() == ' ' || s.back() == '\0')) s.pop_back();
        *volume_label_out = s;
    }
    return true;
}

bool probe_ntfs_boot_sector(const BlockDevice& dev, uint64_t offset) {
    uint8_t vbr[512];
    if (!dev.read_exact(offset, vbr, sizeof(vbr))) return false;
    if (std::memcmp(vbr + 3, "NTFS    ", 8) != 0) return false;
    uint16_t bps = read_le16(vbr + 0x0B);
    uint8_t spc = vbr[0x0D];
    if (bps < 512 || bps > 4096 || (bps & (bps - 1)) != 0) return false;
    if (spc == 0) return false;
    return true;
}

bool probe_exfat_boot_sector(const BlockDevice& dev, uint64_t offset) {
    uint8_t vbr[512];
    if (!dev.read_exact(offset, vbr, sizeof(vbr))) return false;
    if (std::memcmp(vbr + 3, "EXFAT   ", 8) != 0) return false;
    uint8_t bps_shift = vbr[0x6C];
    uint8_t spc_shift = vbr[0x6D];
    if (bps_shift < 9 || bps_shift > 12) return false;
    if (bps_shift + spc_shift > 25) return false; // max 32 MiB cluster
    return true;
}

bool probe_fat32_boot_sector(const BlockDevice& dev, uint64_t offset) {
    uint8_t vbr[512];
    if (!dev.read_exact(offset, vbr, sizeof(vbr))) return false;
    if (vbr[510] != 0x55 || vbr[511] != 0xAA) return false;
    uint16_t bps = read_le16(vbr + 0x0B);
    uint8_t spc = vbr[0x0D];
    uint16_t rsvd = read_le16(vbr + 0x0E);
    uint8_t num_fats = vbr[0x10];
    uint16_t root_ents = read_le16(vbr + 0x11);
    uint16_t fat_sz16 = read_le16(vbr + 0x16);
    uint32_t fat_sz32 = read_le32(vbr + 0x24);
    uint32_t root_clus = read_le32(vbr + 0x2C);

    if (bps < 512 || bps > 4096 || (bps & (bps - 1)) != 0) return false;
    if (spc == 0 || (spc & (spc - 1)) != 0) return false;
    if (rsvd == 0 || num_fats == 0 || num_fats > 4) return false;
    if (root_ents != 0 || fat_sz16 != 0 || fat_sz32 == 0) return false;
    if (root_clus < 2) return false;
    if (std::memcmp(vbr + 0x52, "FAT32", 5) != 0) return false;
    return true;
}

std::string probe_filesystem_type(const BlockDevice& dev, uint64_t offset, std::string* volume_label_out) {
    if (probe_ext4_superblock(dev, offset, volume_label_out)) return "ext4";
    if (probe_ntfs_boot_sector(dev, offset)) return "ntfs";
    if (probe_exfat_boot_sector(dev, offset)) return "exfat";
    if (probe_fat32_boot_sector(dev, offset)) return "fat32";
    return "";
}

} // namespace oer
