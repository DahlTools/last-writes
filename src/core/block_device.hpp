// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace oer {

struct ReadToleranceOptions {
    bool enabled = true;
    uint32_t skip_size_bytes = 512; // 512 B, 4 KB, 64 KB, 256 KB, 1 MB, 4 MB
    uint32_t retries = 1;           // Retry count per failing region before skipping
};

struct ReadErrorStats {
    uint64_t bad_regions = 0;
    uint64_t unreadable_bytes = 0;
};

struct DeviceInfo {
    std::string path;          // e.g. /dev/nvme0n1p2 or \\.\PhysicalDrive0
    std::string name;          // e.g. nvme0n1p2
    std::string model;         // e.g. Samsung SSD 980 PRO
    std::string fs_type;       // e.g. ext4, unknown
    std::string volume_label;  // e.g. Root, Data
    std::string mount_point;   // e.g. /home or empty if unmounted
    uint64_t size_bytes = 0;
    bool is_partition = false;
    bool is_readable = false;
    bool permission_denied = false;

    std::string display_label() const;
};

class BlockDevice {
public:
    virtual ~BlockDevice() = default;

    // Read up to `length` bytes starting at 64-bit byte `offset`.
    // Returns number of bytes read, or 0 on EOF/error.
    virtual size_t read_at(uint64_t offset, void* buffer, size_t length) const = 0;

    // Convenience: read exact `length` bytes; returns true iff all bytes were read.
    bool read_exact(uint64_t offset, void* buffer, size_t length) const;

    // Bad-sector tolerant read: attempts full fast read first; on hardware read error
    // (short/zero read before device EOF), falls back to stepping by `opts.skip_size_bytes`,
    // salvaging every readable sub-block and zero-filling unreadable gaps to preserve offsets.
    // Returns total bytes placed into `buffer` (clamped at device EOF).
    size_t read_tolerant(uint64_t offset,
                         void* buffer,
                         size_t length,
                         const ReadToleranceOptions& opts,
                         ReadErrorStats* stats_out = nullptr,
                         const std::atomic<bool>* cancel_flag = nullptr) const;

    virtual uint64_t size() const = 0;
    virtual uint32_t sector_size() const = 0;
    virtual std::string path() const = 0;
    virtual bool is_open() const = 0;

    // Optional OS page-cache hints for streaming multi-GB/TB scans without thrashing RAM
    virtual void advise_sequential() const {}
    virtual void advise_dontneed(uint64_t /*offset*/, uint64_t /*length*/) const {}

    // Open a raw disk, partition, or disk image file strictly read-only.
    static std::shared_ptr<BlockDevice> open(const std::string& path, std::string& error_out);
};

// Lightweight view into a sub-range (e.g., an ext4 partition inside a whole disk image)
class SliceBlockDevice : public BlockDevice {
public:
    SliceBlockDevice(std::shared_ptr<BlockDevice> parent,
                     uint64_t base_offset,
                     uint64_t slice_size,
                     std::string label = "");

    size_t read_at(uint64_t offset, void* buffer, size_t length) const override;
    uint64_t size() const override { return slice_size_; }
    uint32_t sector_size() const override { return parent_->sector_size(); }
    std::string path() const override { return label_.empty() ? parent_->path() : label_; }
    bool is_open() const override { return parent_ && parent_->is_open(); }

    void advise_sequential() const override {
        if (parent_) parent_->advise_sequential();
    }
    void advise_dontneed(uint64_t offset, uint64_t length) const override {
        if (!parent_ || offset >= slice_size_ || length == 0) return;
        uint64_t clamped = std::min<uint64_t>(length, slice_size_ - offset);
        parent_->advise_dontneed(base_offset_ + offset, clamped);
    }

    uint64_t base_offset() const { return base_offset_; }

private:
    std::shared_ptr<BlockDevice> parent_;
    uint64_t base_offset_ = 0;
    uint64_t slice_size_ = 0;
    std::string label_;
};

// Enumerate local disks and partitions available on the host OS.
std::vector<DeviceInfo> enumerate_block_devices();

// Safety check: returns true if `dest_dir` resides on the same underlying
// partition or block device as `source_path` (which would risk overwriting deleted data).
bool is_same_underlying_device(const std::string& source_path, const std::string& dest_dir);

// Probe filesystem signatures at a given byte offset on an opened BlockDevice.
bool probe_ext4_superblock(const BlockDevice& dev, uint64_t offset, std::string* volume_label_out = nullptr);
bool probe_ntfs_boot_sector(const BlockDevice& dev, uint64_t offset);
bool probe_exfat_boot_sector(const BlockDevice& dev, uint64_t offset);
bool probe_fat32_boot_sector(const BlockDevice& dev, uint64_t offset);
std::string probe_filesystem_type(const BlockDevice& dev, uint64_t offset, std::string* volume_label_out = nullptr);

} // namespace oer
