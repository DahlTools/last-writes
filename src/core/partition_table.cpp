// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/partition_table.hpp"
#include "core/endian_utils.hpp"

#include <cstring>

namespace oer {

std::vector<PartitionInfo> detect_partitions(const BlockDevice& dev) {
    std::vector<PartitionInfo> parts;

    // 1. Check if the device itself is directly formatted as ext4, NTFS, or exFAT
    std::string direct_label;
    std::string direct_fs = probe_filesystem_type(dev, 0, &direct_label);
    if (!direct_fs.empty()) {
        PartitionInfo p;
        p.index = 0;
        p.offset_bytes = 0;
        p.size_bytes = dev.size();
        p.scheme = "Direct";
        p.name = direct_fs;
        p.volume_label = direct_label;
        p.fs_type = direct_fs;
        p.is_ext4 = (direct_fs == "ext4");
        parts.push_back(p);
        return parts;
    }

    uint32_t lba_sz = dev.sector_size();
    if (lba_sz < 512) lba_sz = 512;

    // 2. Check for GPT header at LBA 1 (offset 512 or sector_size)
    auto try_gpt = [&](uint64_t sector_sz) -> bool {
        uint8_t hdr[512];
        if (!dev.read_exact(sector_sz, hdr, sizeof(hdr))) return false;
        if (std::memcmp(hdr, "EFI PART", 8) != 0) return false;

        uint64_t entries_lba = read_le64(hdr + 72);
        uint32_t num_entries = read_le32(hdr + 80);
        uint32_t entry_size = read_le32(hdr + 84);
        if (entry_size < 128 || entry_size > 1024 || num_entries > 4096) return false;

        uint64_t table_offset = entries_lba * sector_sz;
        std::vector<uint8_t> entry(entry_size);
        for (uint32_t i = 0; i < num_entries; ++i) {
            if (!dev.read_exact(table_offset + static_cast<uint64_t>(i) * entry_size,
                                entry.data(), entry_size)) {
                break;
            }
            // Empty entry has all-zero type GUID
            bool zero_guid = true;
            for (int b = 0; b < 16; ++b) {
                if (entry[b] != 0) { zero_guid = false; break; }
            }
            if (zero_guid) continue;

            uint64_t first_lba = read_le64(entry.data() + 32);
            uint64_t last_lba = read_le64(entry.data() + 40);
            if (last_lba < first_lba) continue;

            uint64_t off = first_lba * sector_sz;
            uint64_t sz = (last_lba - first_lba + 1) * sector_sz;
            if (off >= dev.size()) continue;
            if (off + sz > dev.size()) sz = dev.size() - off;

            PartitionInfo p;
            p.index = i + 1;
            p.offset_bytes = off;
            p.size_bytes = sz;
            p.scheme = "GPT";

            // Extract UTF-16LE partition name (bytes 56..127)
            for (int c = 56; c < 128; c += 2) {
                uint16_t ch = read_le16(entry.data() + c);
                if (ch == 0) break;
                if (ch < 128) p.name.push_back(static_cast<char>(ch));
            }
            if (p.name.empty()) p.name = "Partition " + std::to_string(p.index);

            std::string lbl;
            std::string fs = probe_filesystem_type(dev, off, &lbl);
            if (!fs.empty()) {
                p.fs_type = fs;
                p.is_ext4 = (fs == "ext4");
                p.volume_label = lbl;
            }
            parts.push_back(p);
        }
        return !parts.empty();
    };

    if (try_gpt(512) || (lba_sz != 512 && try_gpt(lba_sz))) {
        return parts;
    }

    // 3. Check for MBR partition table at LBA 0
    uint8_t mbr[512];
    if (dev.read_exact(0, mbr, sizeof(mbr)) && mbr[510] == 0x55 && mbr[511] == 0xAA) {
        for (int i = 0; i < 4; ++i) {
            const uint8_t* ent = mbr + 446 + i * 16;
            uint8_t ptype = ent[4];
            uint32_t start_lba = read_le32(ent + 8);
            uint32_t num_sectors = read_le32(ent + 12);
            if (ptype == 0 || num_sectors == 0) continue;

            uint64_t off = static_cast<uint64_t>(start_lba) * 512ULL;
            uint64_t sz = static_cast<uint64_t>(num_sectors) * 512ULL;
            if (off >= dev.size()) continue;
            if (off + sz > dev.size()) sz = dev.size() - off;

            PartitionInfo p;
            p.index = static_cast<uint32_t>(i + 1);
            p.offset_bytes = off;
            p.size_bytes = sz;
            p.scheme = "MBR";
            p.name = "Partition " + std::to_string(p.index);

            std::string lbl;
            std::string fs = probe_filesystem_type(dev, off, &lbl);
            if (!fs.empty()) {
                p.fs_type = fs;
                p.is_ext4 = (fs == "ext4");
                p.volume_label = lbl;
            }
            parts.push_back(p);
        }
    }

    return parts;
}

} // namespace oer
