// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/block_device.hpp"
#include "core/endian_utils.hpp"
#include "core/file_signatures.hpp"
#include "core/raw_carver.hpp"
#include "core/recovery_engine.hpp"
#include "core/recovery_model.hpp"
#include "core/scan_session.hpp"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <vector>

#define CHECK(expr)                                                               \
    do {                                                                          \
        if (!(expr)) {                                                            \
            std::cerr << "TEST FAILURE at " << __FILE__ << ":" << __LINE__        \
                      << " -> " << #expr << "\n";                                 \
            std::exit(1);                                                         \
        }                                                                         \
    } while (0)

namespace fs = std::filesystem;
using namespace oer;

namespace {

// Sparse in-memory 64-bit BlockDevice capable of simulating multi-terabyte drives in a few KB of RAM!
class SparseMockBlockDevice : public BlockDevice {
public:
    explicit SparseMockBlockDevice(uint64_t virtual_size) : size_(virtual_size) {}

    void write_bytes(uint64_t offset, const void* data, size_t len) {
        const auto* p = static_cast<const uint8_t*>(data);
        for (size_t i = 0; i < len; ++i) {
            bytes_[offset + i] = p[i];
        }
    }

    size_t read_at(uint64_t offset, void* buffer, size_t length) const override {
        if (offset >= size_ || length == 0) return 0;
        size_t n = static_cast<size_t>(std::min<uint64_t>(length, size_ - offset));
        auto* out = static_cast<uint8_t*>(buffer);
        std::memset(out, 0, n);

        auto it = bytes_.lower_bound(offset);
        while (it != bytes_.end() && it->first < offset + n) {
            out[it->first - offset] = it->second;
            ++it;
        }
        return n;
    }

    uint64_t size() const override { return size_; }
    uint32_t sector_size() const override { return 512; }
    std::string path() const override { return "mock://4TiB"; }
    bool is_open() const override { return true; }

private:
    uint64_t size_ = 0;
    std::map<uint64_t, uint8_t> bytes_;
};

void write_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

void write_be64(uint8_t* p, uint64_t v) {
    write_be32(p, static_cast<uint32_t>(v >> 32));
    write_be32(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
}

void write_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
}

void write_le32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
}

void write_le16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

std::vector<uint8_t> make_valid_png() {
    // Minimal structurally valid PNG: signature + IHDR + IDAT + IEND
    std::vector<uint8_t> png = {
        0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n',
        0, 0, 0, 13, 'I', 'H', 'D', 'R',
        0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0, 0x90, 0x77, 0x53, 0xDE,
        0, 0, 0, 12, 'I', 'D', 'A', 'T',
        0x08, 0xD7, 0x63, 0xF8, 0xCF, 0xC0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00,
        0x18, 0xDD, 0x8D, 0xB0,
        0, 0, 0, 0, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82
    };
    return png;
}

std::vector<uint8_t> make_valid_pdf() {
    const char* s = "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n";
    return std::vector<uint8_t>(s, s + std::strlen(s));
}

std::vector<uint8_t> read_file_bytes(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void test_terabyte_raw_size_recognition() {
    std::cout << "[TEST] 64-bit multi-GB & multi-TB container size calculation...\n";
    constexpr uint64_t k4TiB = 4ULL << 40;
    SparseMockBlockDevice dev(k4TiB);

    // 1. 12.5 GiB MP4 with 64-bit largesize mdat atom
    {
        uint64_t off = 4096;
        uint8_t ftyp[24] = {};
        write_be32(ftyp, 24);
        std::memcpy(ftyp + 4, "ftypisom", 8);
        dev.write_bytes(off, ftyp, 24);

        uint64_t mdat_len = 12ULL * 1024 * 1024 * 1024 + 512ULL * 1024 * 1024; // 12.5 GiB
        uint8_t mdat[16] = {};
        write_be32(mdat, 1); // size == 1 triggers 64-bit largesize!
        std::memcpy(mdat + 4, "mdat", 4);
        write_be64(mdat + 8, mdat_len);
        dev.write_bytes(off + 24, mdat, 16);

        uint8_t moov[32] = {};
        write_be32(moov, 32);
        std::memcpy(moov + 4, "moov", 4);
        dev.write_bytes(off + 24 + mdat_len, moov, 32);

        uint8_t head[64];
        dev.read_exact(off, head, sizeof(head));
        bool exact = false;
        uint64_t sz = RawCarver::calculate_exact_size(dev, off, k4TiB - off, head, sizeof(head), exact);
        CHECK(exact);
        CHECK(sz == 24ULL + mdat_len + 32ULL);
        std::cout << "  PASS: MP4 64-bit largesize = " << format_bytes(sz) << "\n";
    }

    // 2. 2.5 TiB Matroska MKV with 64-bit EBML VINT Segment size
    {
        uint64_t off = 100ULL << 30;
        // EBML header: 1A 45 DF A3, size = 0x84 (4 bytes), payload = 4 zeros
        uint8_t ebml[9] = {0x1A, 0x45, 0xDF, 0xA3, 0x84, 0x00, 0x00, 0x00, 0x00};
        dev.write_bytes(off, ebml, sizeof(ebml));

        // Segment: 18 53 80 67, 8-byte VINT (marker 0x01 + 7 bytes = 56-bit size)
        uint64_t seg_payload = (2ULL << 40) + (512ULL << 30); // 2.5 TiB
        uint8_t seg[12] = {0x18, 0x53, 0x80, 0x67};
        uint64_t vint = (1ULL << 56) | seg_payload;
        write_be64(seg + 4, vint);
        dev.write_bytes(off + 9, seg, sizeof(seg));

        uint8_t head[64];
        dev.read_exact(off, head, sizeof(head));
        bool exact = false;
        uint64_t sz = RawCarver::calculate_exact_size(dev, off, k4TiB - off, head, sizeof(head), exact);
        CHECK(exact);
        CHECK(sz == 9ULL + 12ULL + seg_payload);
        std::cout << "  PASS: MKV 64-bit EBML Segment = " << format_bytes(sz) << "\n";
    }

    // 3. 1.2 TiB 7-Zip archive
    {
        uint64_t off = 2ULL << 40;
        uint8_t hdr[32] = {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04};
        uint64_t next_off = 1200ULL * 1024 * 1024 * 1024;
        uint64_t next_sz = 4096;
        write_le64(hdr + 12, next_off);
        write_le64(hdr + 20, next_sz);
        dev.write_bytes(off, hdr, sizeof(hdr));

        bool exact = false;
        uint64_t sz = RawCarver::calculate_exact_size(dev, off, k4TiB - off, hdr, sizeof(hdr), exact);
        CHECK(exact);
        CHECK(sz == 32ULL + next_off + next_sz);
        std::cout << "  PASS: 7z 64-bit header = " << format_bytes(sz) << "\n";
    }
}

void test_path_sanitization() {
    std::cout << "[TEST] Path sanitization...\n";
    CHECK(sanitize_relative_path("/../../etc/passwd") == "_/_/etc/passwd");
    CHECK(sanitize_relative_path("/Docs/bad:name*?.txt") == "Docs/bad_name__.txt");
    std::cout << "  PASS: Path sanitization verified.\n";
}

void test_real_ext4_image_and_raw_carving() {
    fs::path tmp_base = fs::temp_directory_path() / "oer_test_suite";
    std::error_code ec;
    fs::remove_all(tmp_base, ec);
    fs::create_directories(tmp_base);

    auto png_bytes = make_valid_png();
    auto pdf_bytes = make_valid_pdf();
    std::string script_str = "#!/bin/bash\necho \"Deploying release build...\"\nexit 0\n";
    std::string note_str = "Project Roadmap Notes\n- Cross-platform Linux/Windows support\n- Ext4 + Raw recovery\n";
    std::string err;
    ScanOptions opts;
    opts.scan_ext4_metadata = true;
    opts.scan_ext4_journal = true;
    opts.scan_raw_carve = true;
    opts.detect_text_without_ext = true;
    opts.include_live_files = false;
    std::atomic<bool> cancel{false};

#ifndef _WIN32
    std::cout << "[TEST] Real ext4 image creation, deletion, metadata + raw recovery...\n";

    fs::create_directories(tmp_base / "src_tree" / "Projects" / "Alpha");
    fs::create_directories(tmp_base / "src_tree" / "Photos");
    fs::create_directories(tmp_base / "src_tree" / "Notes");
    fs::create_directories(tmp_base / "recovered");

    // Write files including extensionless files!
    {
        std::ofstream(tmp_base / "src_tree/Projects/Alpha/report.pdf", std::ios::binary)
            .write(reinterpret_cast<const char*>(pdf_bytes.data()), pdf_bytes.size());
        std::ofstream(tmp_base / "src_tree/Projects/Alpha/deploy_tool", std::ios::binary)
            .write(script_str.data(), script_str.size());
        std::ofstream(tmp_base / "src_tree/Photos/vacation.png", std::ios::binary)
            .write(reinterpret_cast<const char*>(png_bytes.data()), png_bytes.size());
        std::ofstream(tmp_base / "src_tree/Notes/README_NOTES", std::ios::binary)
            .write(note_str.data(), note_str.size());
        std::ofstream(tmp_base / "src_tree/keep_alive.txt", std::ios::binary)
            << "This file stays live and should not be deleted.\n";
    }

    fs::path img_path = tmp_base / "test_ext4.img";
    std::string cmd_mkfs = "truncate -s 32M \"" + img_path.string() + "\" && "
                           "/usr/sbin/mkfs.ext4 -q -F -b 4096 -L TEST_EXT4 -d \"" +
                           (tmp_base / "src_tree").string() + "\" \"" + img_path.string() + "\"";
    int rc = std::system(cmd_mkfs.c_str());
    CHECK(rc == 0);

    std::string cmd_del = "/usr/sbin/debugfs -w -R \"rm Projects/Alpha/report.pdf\" \"" + img_path.string() + "\" >/dev/null 2>&1 && "
                          "/usr/sbin/debugfs -w -R \"rm Projects/Alpha/deploy_tool\" \"" + img_path.string() + "\" >/dev/null 2>&1 && "
                          "/usr/sbin/debugfs -w -R \"rm Photos/vacation.png\" \"" + img_path.string() + "\" >/dev/null 2>&1 && "
                          "/usr/sbin/debugfs -w -R \"rm Notes/README_NOTES\" \"" + img_path.string() + "\" >/dev/null 2>&1";
    rc = std::system(cmd_del.c_str());
    CHECK(rc == 0);

    auto dev = BlockDevice::open(img_path.string(), err);
    CHECK(dev && err.empty());

    size_t live_callbacks = 0;
    auto res = RecoveryEngine::scan(dev, opts, nullptr, cancel,
                                    [&](const RecoveredFile&) { ++live_callbacks; });
    CHECK(res.ext4_detected);
    CHECK(live_callbacks == res.files.size());
    CHECK(res.primary_superblock.volume_name == "TEST_EXT4");
    CHECK(res.root != nullptr);

    std::cout << "  Detected " << res.files.size() << " recoverable item(s):\n";
    bool found_pdf = false, found_script = false, found_png = false, found_notes = false;
    std::vector<const RecoveredFile*> to_recover;

    for (const auto& f : res.files) {
        std::cout << "    - " << f.full_path << " (" << f.size_bytes << " B, "
                  << f.detected_type << ", " << recovery_source_name(f.source) << ")\n";
        if (f.full_path == "/Projects/Alpha/report.pdf") found_pdf = true;
        if (f.full_path == "/Projects/Alpha/deploy_tool") {
            found_script = true;
            CHECK(f.detected_type.find("Shell Script") != std::string::npos);
        }
        if (f.full_path == "/Photos/vacation.png") found_png = true;
        if (f.full_path == "/Notes/README_NOTES") {
            found_notes = true;
            CHECK(f.detected_type.find("Text") != std::string::npos);
        }
        if (f.has_data) to_recover.push_back(&f);
    }

    CHECK(found_pdf && "Deleted PDF with full path must be found");
    CHECK(found_script && "Deleted extensionless shell script with full path must be found");
    CHECK(found_png && "Deleted PNG with full path must be found");
    CHECK(found_notes && "Deleted extensionless text file with full path must be found");

    // Recover all detected files and verify exact byte-for-byte integrity!
    auto sum = RecoveryEngine::recover_files(res, to_recover, (tmp_base / "recovered").string(), nullptr, cancel);
    CHECK(sum.failed_files == 0);
    CHECK(sum.recovered_files >= 4);

    CHECK(read_file_bytes(tmp_base / "recovered/Projects/Alpha/report.pdf") == pdf_bytes);
    CHECK(read_file_bytes(tmp_base / "recovered/Photos/vacation.png") == png_bytes);
    auto rec_script = read_file_bytes(tmp_base / "recovered/Projects/Alpha/deploy_tool");
    CHECK(std::string(rec_script.begin(), rec_script.end()) == script_str);
    auto rec_note = read_file_bytes(tmp_base / "recovered/Notes/README_NOTES");
    CHECK(std::string(rec_note.begin(), rec_note.end()) == note_str);

    std::cout << "  PASS: All 4 deleted ext4 files (with full paths & extensionless types) recovered byte-for-byte!\n";

    // Test Save & Load Scan Session (.lwscan) round-trip + recovery from loaded session!
    {
        fs::path sess_file = tmp_base / "saved_scan.lwscan";
        std::string serr, lerr, lwarn;
        CHECK(save_scan_session(res, sess_file.string(), serr));
        CHECK(serr.empty());

        auto loaded = load_scan_session(sess_file.string(), lerr, lwarn);
        CHECK(loaded != nullptr);
        CHECK(lerr.empty());
        CHECK(lwarn.empty());
        CHECK(loaded->files.size() == res.files.size());
        CHECK(loaded->source_device != nullptr && loaded->source_device->is_open());

        std::vector<const RecoveredFile*> loaded_files;
        for (const auto& lf : loaded->files) {
            if (lf.has_data) loaded_files.push_back(&lf);
        }
        fs::path rec2 = tmp_base / "recovered_from_session";
        auto sum2 = RecoveryEngine::recover_files(*loaded, loaded_files, rec2.string(), nullptr, cancel);
        CHECK(sum2.failed_files == 0);
        CHECK(sum2.recovered_files >= 4);
        CHECK(read_file_bytes(rec2 / "Photos/vacation.png") == png_bytes);
        CHECK(read_file_bytes(rec2 / "Projects/Alpha/report.pdf") == pdf_bytes);
        std::cout << "  PASS: Save/Load .oerscan session round-trip + recovery verified!\n";
    }

    // Verify wiped extent header (0xF30A with eh_entries == 0) is NOT treated as valid block map
    {
        Ext4Inode wiped;
        wiped.mode = EXT4_S_IFREG | 0644;
        wiped.flags = EXT4_EXTENTS_FL;
        wiped.has_extents = true;
        wiped.raw_iblock[0] = 0x0A;
        wiped.raw_iblock[1] = 0xF3; // EXT4_EXTENT_MAGIC
        wiped.raw_iblock[2] = 0x00;
        wiped.raw_iblock[3] = 0x00; // eh_entries == 0!
        wiped.raw_iblock[4] = 0x04;
        wiped.raw_iblock[5] = 0x00; // eh_max == 4
        CHECK(!wiped.has_valid_block_map());
        wiped.raw_iblock[2] = 0x01; // eh_entries == 1
        CHECK(wiped.has_valid_block_map());
        std::cout << "  PASS: Wiped ext4 extent header (0xF30A, entries=0) properly rejected!\n";
    }

    // Verify ghost extent leaf slot recovery when eh_entries was decremented on a deleted file
    {
        // Locate the deleted inode of vacation.png inside img_path, zero its eh_entries from 1 -> 0
        // (leaving the intact extent entry in slot 0 slack space!), and verify ghost recovery still
        // recovers all 69 bytes intact!
        uint32_t png_ino = 0;
        for (const auto& f : res.files) {
            if (f.full_path == "/Photos/vacation.png") { png_ino = f.inode; break; }
        }
        CHECK(png_ino > 0);
        // Find inode table offset for group 0
        Ext4Superblock sb = res.primary_superblock;
        uint32_t g = (png_ino - 1) / sb.inodes_per_group;
        uint32_t idx = (png_ino - 1) % sb.inodes_per_group;
        uint8_t gd_raw[64]{};
        CHECK(dev->read_exact(sb.block_size + static_cast<uint64_t>(g) * sb.desc_size, gd_raw, sb.desc_size));
        uint64_t itable_blk = read_le32(gd_raw + 8);
        if (sb.is_64bit && sb.desc_size >= 64) {
            itable_blk |= (static_cast<uint64_t>(read_le32(gd_raw + 0x28)) << 32);
        }
        uint64_t ino_off = itable_blk * sb.block_size + static_cast<uint64_t>(idx) * sb.inode_size;

        // Copy image to a new file and simulate eh_entries decremented to 0 while slot 0 remains
        fs::path ghost_img = tmp_base / "ghost_ext4.img";
        fs::copy_file(img_path, ghost_img, fs::copy_options::overwrite_existing);
        {
            std::fstream fs_io(ghost_img, std::ios::in | std::ios::out | std::ios::binary);
            CHECK(fs_io.good());
            // eh_entries is at inode offset 0x28 + 2 = 0x2A
            uint8_t zero2[2] = {0, 0};
            fs_io.seekp(static_cast<std::streamoff>(ino_off + 0x2A));
            fs_io.write(reinterpret_cast<const char*>(zero2), 2);
        }

        auto gdev = BlockDevice::open(ghost_img.string(), err);
        CHECK(gdev != nullptr);
        ScanOptions gopts = opts;
        gopts.scan_raw_carve = false;
        auto gres = RecoveryEngine::scan(gdev, gopts, nullptr, cancel);
        bool ghost_ok = false;
        for (const auto& f : gres.files) {
            if (f.full_path == "/Photos/vacation.png" && f.has_data &&
                !f.incomplete_extents && f.mapped_bytes == png_bytes.size()) {
                ghost_ok = true;
            }
        }
        CHECK(ghost_ok && "Ghost extent slack slot must recover full file even when eh_entries==0");
        std::cout << "  PASS: Ghost extent slot recovery restored full file after eh_entries zeroing!\n";
    }
#endif // !_WIN32

    // Verify ee_len == 0 delta-length recovery + orphan 0xF30A leaf block stitching!
    {
        SparseMockBlockDevice sdev(1024ULL * 1024 * 1024); // 1 GiB mock ext4 space
        Ext4Superblock sb;
        sb.valid = true;
        sb.block_size = 4096;
        sb.blocks_count = 262144; // 1 GiB

        // Construct an incomplete 4-block file that currently only has logical blocks 0..1 mapped
        RecoveredFile rf;
        rf.id = 1;
        rf.inode = 999;
        rf.name = "big_container";
        rf.full_path = "/big_container";
        rf.size_bytes = 4 * 4096;
        rf.mapped_bytes = 2 * 4096;
        rf.is_deleted = true;
        rf.has_data = true;
        rf.incomplete_extents = true;
        rf.runs.push_back({100ULL * 4096, 2 * 4096, false});

        // Build an orphan 4 KiB leaf block whose eh_entries==0 AND ee_len==0 (exactly like
        // Linux ext4_ext_rm_leaf!), containing logical blocks 2 (phys 500) and 3 (phys 700)!
        OrphanExtentBlock ob;
        ob.fs_block = 50;
        ob.first_logical = 2;
        ob.active_entries = 0;
        ob.data.assign(4096, 0);
        // Header: magic=0xF30A, entries=0, max=340, depth=0
        ob.data[0] = 0x0A; ob.data[1] = 0xF3;
        ob.data[2] = 0x00; ob.data[3] = 0x00;
        ob.data[4] = 0x54; ob.data[5] = 0x01; // 340
        ob.data[6] = 0x00; ob.data[7] = 0x00;
        // Slot 0: ee_block=2, ee_len=0 (WIPED!), phys=500
        ob.data[12] = 2;
        ob.data[20] = static_cast<uint8_t>(500 & 0xFF);
        ob.data[21] = static_cast<uint8_t>((500 >> 8) & 0xFF);
        // Slot 1: ee_block=3, ee_len=0 (WIPED!), phys=700
        ob.data[24] = 3;
        ob.data[32] = static_cast<uint8_t>(700 & 0xFF);
        ob.data[33] = static_cast<uint8_t>((700 >> 8) & 0xFF);

        std::vector<RecoveredFile> flist = {rf};
        size_t improved = Ext4Scanner::stitch_orphan_extent_blocks(sdev, sb, {}, {ob}, flist);
        CHECK(improved == 1);
        CHECK(!flist[0].incomplete_extents);
        CHECK(flist[0].mapped_bytes == 4 * 4096);
        CHECK(flist[0].runs.size() == 3);
        CHECK(flist[0].runs[1].disk_offset == 500ULL * 4096 && flist[0].runs[1].length == 4096);
        CHECK(flist[0].runs[2].disk_offset == 700ULL * 4096 && flist[0].runs[2].length == 4096);
        std::cout << "  PASS: Orphan 0xF30A leaf stitching + ee_len==0 delta-length reconstruction verified!\n";
    }

    // Also test pure raw carving on an image with NO ext4 superblock at all!
    fs::path raw_img = tmp_base / "raw_only.img";
    {
        std::vector<uint8_t> raw_disk(256 * 1024, 0);
        std::memcpy(raw_disk.data() + 4096, png_bytes.data(), png_bytes.size());
        std::memcpy(raw_disk.data() + 16384, pdf_bytes.data(), pdf_bytes.size());
        std::memcpy(raw_disk.data() + 32768, script_str.data(), script_str.size());
        std::ofstream(raw_img, std::ios::binary)
            .write(reinterpret_cast<const char*>(raw_disk.data()), raw_disk.size());
    }

    auto raw_dev = BlockDevice::open(raw_img.string(), err);
    CHECK(raw_dev);
    auto raw_res = RecoveryEngine::scan(raw_dev, opts, nullptr, cancel);
    CHECK(!raw_res.ext4_detected);
    bool raw_png = false, raw_pdf = false, raw_sh = false;
    for (const auto& f : raw_res.files) {
        if (f.primary_offset == 4096 && f.size_bytes == png_bytes.size()) raw_png = true;
        if (f.primary_offset == 16384 && f.size_bytes == pdf_bytes.size()) raw_pdf = true;
        if (f.primary_offset == 32768 && f.size_bytes == script_str.size()) raw_sh = true;
    }
    CHECK(raw_png && raw_pdf && raw_sh);
    // Also verify 64-bit Hex Inspector read_file_slice() on raw carved PNG
    for (const auto& f : raw_res.files) {
        if (f.primary_offset == 4096) {
            std::vector<uint8_t> slice(png_bytes.size());
            size_t got = RecoveryEngine::read_file_slice(raw_res, f, 0, slice.data(), slice.size());
            CHECK(got == png_bytes.size() && slice == png_bytes);
        }
    }
    std::cout << "  PASS: Pure raw carving + Hex Inspector read_file_slice() verified!\n";

    fs::remove_all(tmp_base, ec);
}

// Simulated failing drive with bad sector ranges that return short/0 reads (like hardware EIO)
class FaultyMockBlockDevice : public BlockDevice {
public:
    explicit FaultyMockBlockDevice(std::vector<uint8_t> backing) : data_(std::move(backing)) {}

    void add_bad_range(uint64_t start, uint64_t len) { bad_ranges_.push_back({start, start + len}); }

    size_t read_at(uint64_t offset, void* buffer, size_t length) const override {
        if (offset >= data_.size() || length == 0) return 0;
        size_t want = static_cast<size_t>(std::min<uint64_t>(length, data_.size() - offset));
        uint64_t end = offset + want;

        // Find earliest bad range overlapping [offset, end)
        uint64_t first_bad = end;
        for (const auto& [bs, be] : bad_ranges_) {
            if (be > offset && bs < end) {
                uint64_t hit = std::max(offset, bs);
                if (hit < first_bad) first_bad = hit;
            }
        }
        if (first_bad == offset) return 0; // Immediate EIO on bad sector
        size_t readable = static_cast<size_t>(first_bad - offset);
        std::memcpy(buffer, data_.data() + offset, readable);
        return readable;
    }

    uint64_t size() const override { return data_.size(); }
    uint32_t sector_size() const override { return 512; }
    std::string path() const override { return "mock://faulty_hdd"; }
    bool is_open() const override { return true; }

private:
    std::vector<uint8_t> data_;
    std::vector<std::pair<uint64_t, uint64_t>> bad_ranges_;
};

void test_bad_sector_tolerance_and_fat32() {
    fs::path tmp_base = fs::temp_directory_path() / "oer_badsec_fat32_test";
    std::error_code ec;
    fs::remove_all(tmp_base, ec);
    fs::create_directories(tmp_base);

    // --- TEST A: Bad-Sector Tolerance (512 B precision vs 4 KB fast skip) + Drive Cloner ---
    std::cout << "[TEST] Bad-sector error tolerance (512 B & 4 KB skip) + Drive Imager...\n";
    {
        std::vector<uint8_t> disk(64 * 1024);
        for (size_t i = 0; i < disk.size(); ++i) disk[i] = static_cast<uint8_t>((i * 37 + 13) & 0xFF);
        auto faulty = std::make_shared<FaultyMockBlockDevice>(disk);
        // Inject two bad 512-byte sectors at offset 4096 and offset 32768
        faulty->add_bad_range(4096, 512);
        faulty->add_bad_range(32768, 512);

        // 1. 512 B skip size -> salvages 100% of all healthy bytes around both bad sectors!
        std::vector<uint8_t> out512(disk.size(), 0xAA);
        ReadToleranceOptions tol512;
        tol512.enabled = true;
        tol512.skip_size_bytes = 512;
        tol512.retries = 1;
        ReadErrorStats st512;
        size_t got = faulty->read_tolerant(0, out512.data(), out512.size(), tol512, &st512);
        CHECK(got == disk.size());
        CHECK(st512.bad_regions == 2);
        CHECK(st512.unreadable_bytes == 1024);
        // Bytes before, between, and after bad sectors MUST match original data byte-for-byte!
        CHECK(std::memcmp(out512.data(), disk.data(), 4096) == 0);
        CHECK(std::memcmp(out512.data() + 4608, disk.data() + 4608, 32768 - 4608) == 0);
        CHECK(std::memcmp(out512.data() + 33280, disk.data() + 33280, disk.size() - 33280) == 0);
        // Bad sectors themselves must be zero-filled
        for (size_t i = 4096; i < 4608; ++i) CHECK(out512[i] == 0);
        for (size_t i = 32768; i < 33280; ++i) CHECK(out512[i] == 0);

        // 2. Drive Cloner (.img) using 4 KB skip slider
        ReadToleranceOptions tol4k;
        tol4k.enabled = true;
        tol4k.skip_size_bytes = 4096;
        tol4k.retries = 0;
        std::atomic<bool> cancel{false};
        fs::path clone_path = tmp_base / "cloned.img";
        auto csum = RecoveryEngine::clone_device_to_image(faulty, clone_path.string(), tol4k, nullptr, cancel);
        CHECK(csum.success && !csum.cancelled);
        CHECK(csum.bytes_written == disk.size());
        CHECK(csum.bad_regions_skipped == 2);
        CHECK(csum.unreadable_bytes == 8192);
        auto cloned = read_file_bytes(clone_path);
        CHECK(cloned.size() == disk.size());
        CHECK(std::memcmp(cloned.data() + 8192, disk.data() + 8192, 32768 - 8192) == 0);
        std::cout << "  PASS: Bad-sector skipping (512 B & 4 KB) + Drive Cloner verified!\n";
    }

    // --- TEST B: Native FAT32 Recovery (Deleted LFN + Subdirectory + CSV Export) ---
    std::cout << "[TEST] Native FAT32 deleted LFN entries, subdirectories & CSV export...\n";
    {
        constexpr uint64_t kVolSize = 4ULL * 1024 * 1024;
        auto dev = std::make_shared<SparseMockBlockDevice>(kVolSize);

        // FAT32 VBR at offset 0: 512 B/sec, 8 sec/clus (4096 B), rsvd=32, 2 FATs of 64 sec each
        // Data region starts at (32 + 2*64) * 512 = 160 * 512 = 81920
        uint8_t vbr[512]{};
        vbr[0] = 0xEB; vbr[1] = 0x58; vbr[2] = 0x90;
        write_le16(vbr + 0x0B, 512);
        vbr[0x0D] = 8;
        write_le16(vbr + 0x0E, 32);
        vbr[0x10] = 2;
        write_le32(vbr + 0x20, static_cast<uint32_t>(kVolSize / 512));
        write_le32(vbr + 0x24, 64);
        write_le32(vbr + 0x2C, 2); // root cluster = 2
        std::memcpy(vbr + 0x47, "USB_BACKUP ", 11);
        std::memcpy(vbr + 0x52, "FAT32   ", 8);
        vbr[510] = 0x55; vbr[511] = 0xAA;
        dev->write_bytes(0, vbr, sizeof(vbr));

        auto fat_set = [&](uint32_t c, uint32_t val) {
            uint8_t b[4];
            write_le32(b, val);
            dev->write_bytes(32ULL * 512 + static_cast<uint64_t>(c) * 4, b, 4);
        };
        auto clus_off = [](uint32_t c) { return 160ULL * 512 + static_cast<uint64_t>(c - 2) * 4096; };

        // Mark root dir (2) and live subdir (3) EOC in FAT; deleted file clusters (10, 11) stay 0 (free)!
        fat_set(2, 0x0FFFFFFF);
        fat_set(3, 0x0FFFFFFF);

        auto make_lfn_and_83 = [](bool deleted, bool is_dir, uint32_t clus, uint32_t sz,
                                  const std::string& long_name, const char short11[11]) {
            std::vector<uint8_t> out;
            // Single LFN entry (up to 13 chars)
            uint8_t lfn[32]{};
            lfn[0] = deleted ? 0xE5 : 0x41;
            lfn[11] = 0x0F;
            lfn[13] = 0x42; // consistent checksum
            static constexpr size_t kOffs[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
            for (size_t i = 0; i < 13; ++i) {
                uint16_t ch = (i < long_name.size()) ? static_cast<uint8_t>(long_name[i])
                                                     : (i == long_name.size() ? 0x0000 : 0xFFFF);
                write_le16(lfn + kOffs[i], ch);
            }
            out.insert(out.end(), lfn, lfn + 32);

            uint8_t s[32]{};
            std::memcpy(s, short11, 11);
            if (deleted) s[0] = 0xE5;
            s[11] = is_dir ? 0x10 : 0x20;
            write_le16(s + 20, static_cast<uint16_t>(clus >> 16));
            write_le16(s + 26, static_cast<uint16_t>(clus & 0xFFFF));
            write_le32(s + 28, sz);
            out.insert(out.end(), s, s + 32);
            return out;
        };

        auto pdf_bytes = make_valid_pdf();
        std::string sh_str = "#!/usr/bin/env python3\nprint('hello from deleted fat32')\n";

        // Root dir (cluster 2): live folder "Camera" (clus 3) + deleted extensionless script "backup_job" (clus 10)
        std::vector<uint8_t> root_dir;
        auto d_cam = make_lfn_and_83(false, true, 3, 0, "Camera", "CAMERA     ");
        auto f_sh  = make_lfn_and_83(true, false, 10, static_cast<uint32_t>(sh_str.size()), "backup_job", "BACKUP~1   ");
        root_dir.insert(root_dir.end(), d_cam.begin(), d_cam.end());
        root_dir.insert(root_dir.end(), f_sh.begin(), f_sh.end());
        dev->write_bytes(clus_off(2), root_dir.data(), root_dir.size());

        // Subdir "Camera" (cluster 3): deleted PDF "receipt.pdf" (clus 11)
        auto f_pdf = make_lfn_and_83(true, false, 11, static_cast<uint32_t>(pdf_bytes.size()), "receipt.pdf", "RECEIP~1PDF");
        dev->write_bytes(clus_off(3), f_pdf.data(), f_pdf.size());

        dev->write_bytes(clus_off(10), sh_str.data(), sh_str.size());
        dev->write_bytes(clus_off(11), pdf_bytes.data(), pdf_bytes.size());

        ScanOptions opts;
        opts.scan_raw_carve = false;
        std::atomic<bool> cancel{false};
        auto res = RecoveryEngine::scan(dev, opts, nullptr, cancel);
        CHECK(res.detected_fs_type == "fat32");
        CHECK(res.files.size() == 2);

        bool got_py = false, got_pdf = false;
        std::vector<const RecoveredFile*> to_rec;
        for (const auto& f : res.files) {
            if (f.full_path == "/backup_job" && f.detected_type.find("Python Script") != std::string::npos) got_py = true;
            if (f.full_path == "/Camera/receipt.pdf") got_pdf = true;
            to_rec.push_back(&f);
        }
        CHECK(got_py && got_pdf);

        auto sum = RecoveryEngine::recover_files(res, to_rec, (tmp_base / "fat32_out").string(), nullptr, cancel);
        CHECK(sum.recovered_files == 2 && sum.failed_files == 0);
        CHECK(read_file_bytes(tmp_base / "fat32_out/Camera/receipt.pdf") == pdf_bytes);
        auto rpy = read_file_bytes(tmp_base / "fat32_out/backup_job");
        CHECK(std::string(rpy.begin(), rpy.end()) == sh_str);

        std::string csv_err;
        fs::path csv_path = tmp_base / "report.csv";
        CHECK(RecoveryEngine::export_scan_report_csv(res, csv_path.string(), csv_err));
        auto csv_data = read_file_bytes(csv_path);
        std::string csv_txt(csv_data.begin(), csv_data.end());
        CHECK(csv_txt.find("/Camera/receipt.pdf") != std::string::npos);
        CHECK(csv_txt.find("/backup_job") != std::string::npos);
        std::cout << "  PASS: FAT32 deleted LFN recovery + CSV report export verified!\n";
    }

    fs::remove_all(tmp_base, ec);
}

void test_ntfs_and_exfat_recovery() {
    auto png_bytes = make_valid_png();
    auto pdf_bytes = make_valid_pdf();
    std::string script_str = "#!/bin/bash\necho \"exfat backup script\"\n";
    std::string note_str = "Resident NTFS deleted secret note without extension\n";
    fs::path tmp_base = fs::temp_directory_path() / "oer_ntfs_exfat_test";
    std::error_code ec;
    fs::remove_all(tmp_base, ec);
    fs::create_directories(tmp_base);

    // --- TEST A: Native NTFS ($MFT + $Bitmap + Resident & Non-Resident Deleted Files) ---
    std::cout << "[TEST] Native NTFS $MFT + $Bitmap deleted file & full path recovery...\n";
    {
        constexpr uint64_t kVolSize = 4ULL * 1024 * 1024; // 4 MiB, 4096 B clusters (1024 clusters)
        auto dev = std::make_shared<SparseMockBlockDevice>(kVolSize);

        // NTFS VBR at offset 0
        uint8_t vbr[512]{};
        std::memcpy(vbr + 3, "NTFS    ", 8);
        write_le16(vbr + 0x0B, 512);  // bytes_per_sector
        vbr[0x0D] = 8;                // sectors_per_cluster -> 4096 B
        write_le64(vbr + 0x28, kVolSize / 512);
        write_le64(vbr + 0x30, 4);    // $MFT starts at LCN 4 (offset 16384)
        write_le64(vbr + 0x38, 16);   // $MFTMirr
        vbr[0x40] = static_cast<uint8_t>(-10); // 1024-byte MFT records
        vbr[510] = 0x55; vbr[511] = 0xAA;
        dev->write_bytes(0, vbr, sizeof(vbr));

        auto build_mft_rec = [](uint16_t flags, const std::vector<uint8_t>& attrs) {
            std::vector<uint8_t> rec(1024, 0);
            std::memcpy(rec.data(), "FILE", 4);
            write_le16(rec.data() + 4, 48);    // USA offset
            write_le16(rec.data() + 6, 3);     // USA count (1 seq + 2 sectors)
            write_le16(rec.data() + 0x14, 56); // first attr offset
            write_le16(rec.data() + 0x16, flags);
            uint32_t used = static_cast<uint32_t>(56 + attrs.size() + 4);
            write_le32(rec.data() + 0x18, used);
            write_le32(rec.data() + 0x1C, 1024);
            std::memcpy(rec.data() + 56, attrs.data(), attrs.size());
            write_le32(rec.data() + 56 + attrs.size(), 0xFFFFFFFFU);
            // Apply valid USA fixup stamps
            uint16_t usn = 1;
            write_le16(rec.data() + 48, usn);
            write_le16(rec.data() + 50, read_le16(rec.data() + 510));
            write_le16(rec.data() + 52, read_le16(rec.data() + 1022));
            write_le16(rec.data() + 510, usn);
            write_le16(rec.data() + 1022, usn);
            return rec;
        };

        auto make_fn_attr = [](uint64_t parent_ref, const std::string& name) {
            std::vector<uint8_t> val(66 + name.size() * 2, 0);
            write_le64(val.data(), parent_ref);
            val[64] = static_cast<uint8_t>(name.size());
            val[65] = 3; // Win32 & DOS
            for (size_t i = 0; i < name.size(); ++i) {
                write_le16(val.data() + 66 + i * 2, static_cast<uint8_t>(name[i]));
            }
            uint32_t alen = static_cast<uint32_t>((24 + val.size() + 7) & ~7ULL);
            std::vector<uint8_t> attr(alen, 0);
            write_le32(attr.data(), 0x30); // $FILE_NAME
            write_le32(attr.data() + 4, alen);
            write_le32(attr.data() + 16, static_cast<uint32_t>(val.size()));
            write_le16(attr.data() + 20, 24);
            std::memcpy(attr.data() + 24, val.data(), val.size());
            return attr;
        };

        auto make_res_data = [](const void* data, size_t len) {
            uint32_t alen = static_cast<uint32_t>((24 + len + 7) & ~7ULL);
            std::vector<uint8_t> attr(alen, 0);
            write_le32(attr.data(), 0x80); // $DATA
            write_le32(attr.data() + 4, alen);
            write_le32(attr.data() + 16, static_cast<uint32_t>(len));
            write_le16(attr.data() + 20, 24);
            std::memcpy(attr.data() + 24, data, len);
            return attr;
        };

        auto make_nonres_data = [](uint64_t lcn, uint64_t clus_cnt, uint64_t real_sz) {
            std::vector<uint8_t> run = {0x11, static_cast<uint8_t>(clus_cnt), static_cast<uint8_t>(lcn), 0x00};
            uint32_t alen = static_cast<uint32_t>((64 + run.size() + 7) & ~7ULL);
            std::vector<uint8_t> attr(alen, 0);
            write_le32(attr.data(), 0x80); // $DATA
            write_le32(attr.data() + 4, alen);
            attr[8] = 1; // non-resident
            write_le64(attr.data() + 16, 0);
            write_le64(attr.data() + 24, clus_cnt - 1);
            write_le16(attr.data() + 32, 64);
            write_le64(attr.data() + 40, clus_cnt * 4096);
            write_le64(attr.data() + 48, real_sz);
            write_le64(attr.data() + 56, real_sz);
            std::memcpy(attr.data() + 64, run.data(), run.size());
            return attr;
        };

        // Record 0 ($MFT): 8 clusters (32 records) starting at LCN 4
        auto r0 = build_mft_rec(0x01, make_nonres_data(4, 8, 32 * 1024));
        dev->write_bytes(4 * 4096 + 0 * 1024, r0.data(), r0.size());

        // Record 5 (Root directory ".")
        auto r5 = build_mft_rec(0x03, make_fn_attr(5, "."));
        dev->write_bytes(4 * 4096 + 5 * 1024, r5.data(), r5.size());

        // Record 6 ($Bitmap): mark clusters 0..19 allocated; cluster 30 (deleted PNG) is FREE!
        std::vector<uint8_t> bmp(128, 0);
        bmp[0] = 0xFF; bmp[1] = 0xFF; bmp[2] = 0x0F; // clusters 0..19 allocated
        auto r6 = build_mft_rec(0x01, make_res_data(bmp.data(), bmp.size()));
        dev->write_bytes(4 * 4096 + 6 * 1024, r6.data(), r6.size());

        // Record 20 (Live folder "Documents" under root 5)
        auto r20 = build_mft_rec(0x03, make_fn_attr(5, "Documents"));
        dev->write_bytes(4 * 4096 + 20 * 1024, r20.data(), r20.size());

        // Record 21 (Deleted resident extensionless file /Documents/secret_note)
        auto a21 = make_fn_attr(20, "secret_note");
        auto d21 = make_res_data(note_str.data(), note_str.size());
        a21.insert(a21.end(), d21.begin(), d21.end());
        auto r21 = build_mft_rec(0x00, a21); // flags=0 -> DELETED!
        dev->write_bytes(4 * 4096 + 21 * 1024, r21.data(), r21.size());

        // Record 22 (Deleted non-resident file /Documents/photo.png at LCN 30)
        dev->write_bytes(30 * 4096, png_bytes.data(), png_bytes.size());
        auto a22 = make_fn_attr(20, "photo.png");
        auto d22 = make_nonres_data(30, 1, png_bytes.size());
        a22.insert(a22.end(), d22.begin(), d22.end());
        auto r22 = build_mft_rec(0x00, a22); // flags=0 -> DELETED!
        dev->write_bytes(4 * 4096 + 22 * 1024, r22.data(), r22.size());

        // Record 23 (Existing LIVE resident file /Documents/live_doc.txt)
        std::string live_str = "Still alive on NTFS!\n";
        auto a23 = make_fn_attr(20, "live_doc.txt");
        auto d23 = make_res_data(live_str.data(), live_str.size());
        a23.insert(a23.end(), d23.begin(), d23.end());
        auto r23 = build_mft_rec(0x01, a23); // flags=0x01 -> LIVE!
        dev->write_bytes(4 * 4096 + 23 * 1024, r23.data(), r23.size());

        ScanOptions opts;
        opts.scan_raw_carve = false;
        std::atomic<bool> cancel{false};
        auto res = RecoveryEngine::scan(dev, opts, nullptr, cancel);
        CHECK(res.detected_fs_type == "ntfs");
        CHECK(!res.live_files_loaded);
        CHECK(res.files.size() == 2);

        bool got_note = false, got_png = false;
        std::vector<const RecoveredFile*> to_rec;
        for (const auto& f : res.files) {
            if (f.full_path == "/Documents/secret_note" && !f.possibly_overwritten && f.has_data) got_note = true;
            if (f.full_path == "/Documents/photo.png" && !f.possibly_overwritten && f.has_data) got_png = true;
            to_rec.push_back(&f);
        }
        CHECK(got_note && got_png);

        // Now verify on-demand metadata-only load_existing_files() merges /Documents/live_doc.txt cleanly!
        size_t live_added = RecoveryEngine::load_existing_files(res, ReadToleranceOptions{}, nullptr, cancel);
        CHECK(live_added == 1);
        CHECK(res.live_files_loaded);
        CHECK(res.files.size() == 3);
        bool got_live = false;
        for (const auto& f : res.files) {
            if (f.full_path == "/Documents/live_doc.txt" && !f.is_deleted && f.has_data) got_live = true;
        }
        CHECK(got_live);
        // Calling a second time must be idempotent (0 duplicates)
        CHECK(RecoveryEngine::load_existing_files(res, ReadToleranceOptions{}, nullptr, cancel) == 0);
        CHECK(res.files.size() == 3);

        // Re-collect deleted files after vector reallocation
        to_rec.clear();
        for (const auto& f : res.files) {
            if (f.is_deleted) to_rec.push_back(&f);
        }

        auto sum = RecoveryEngine::recover_files(res, to_rec, (tmp_base / "ntfs_out").string(), nullptr, cancel);
        CHECK(sum.recovered_files == 2 && sum.failed_files == 0);
        CHECK(read_file_bytes(tmp_base / "ntfs_out/Documents/photo.png") == png_bytes);
        auto rnote = read_file_bytes(tmp_base / "ntfs_out/Documents/secret_note");
        CHECK(std::string(rnote.begin(), rnote.end()) == note_str);
        std::cout << "  PASS: NTFS deleted resident extensionless & non-resident files recovered byte-for-byte!\n";
    }

    // --- TEST B: Native exFAT (Misaligned ClusterHeapOffset + Deleted 0x05/0x40/0x41 Sets) ---
    std::cout << "[TEST] Native exFAT deleted entries, subdirectories & full path recovery...\n";
    {
        constexpr uint64_t kVolSize = 4ULL * 1024 * 1024;
        auto dev = std::make_shared<SparseMockBlockDevice>(kVolSize);

        // exFAT VBR at offset 0 with odd ClusterHeapOffset = 129 sectors (not 4K-aligned!)
        uint8_t vbr[512]{};
        std::memcpy(vbr + 3, "EXFAT   ", 8);
        write_le32(vbr + 0x50, 24);   // FatOffset = 24 sectors
        write_le32(vbr + 0x54, 100);  // FatLength = 100 sectors
        write_le32(vbr + 0x58, 129);  // ClusterHeapOffset = 129 sectors (66048 B!)
        write_le32(vbr + 0x5C, 500);  // ClusterCount = 500
        write_le32(vbr + 0x60, 2);    // RootDirCluster = 2
        vbr[0x6C] = 9;                // 512 B/sector
        vbr[0x6D] = 3;                // 8 sectors/cluster -> 4096 B cluster
        vbr[510] = 0x55; vbr[511] = 0xAA;
        dev->write_bytes(0, vbr, sizeof(vbr));

        auto clus_off = [](uint32_t c) { return 129ULL * 512 + static_cast<uint64_t>(c - 2) * 4096; };

        auto make_exfat_entry_set = [](bool deleted, bool is_dir, bool no_fat_chain,
                                       uint32_t first_clus, uint64_t data_len, const std::string& name) {
            uint8_t name_ents = static_cast<uint8_t>((name.size() + 14) / 15);
            uint8_t sec_cnt = static_cast<uint8_t>(1 + name_ents);
            std::vector<uint8_t> out((1 + sec_cnt) * 32, 0);
            // File entry
            out[0] = deleted ? 0x05 : 0x85;
            out[1] = sec_cnt;
            write_le16(out.data() + 4, is_dir ? 0x0010 : 0x0020);
            // Stream extension
            out[32 + 0] = deleted ? 0x40 : 0xC0;
            out[32 + 1] = no_fat_chain ? 0x03 : 0x01;
            out[32 + 3] = static_cast<uint8_t>(name.size());
            write_le64(out.data() + 32 + 8, data_len);
            write_le32(out.data() + 32 + 20, first_clus);
            write_le64(out.data() + 32 + 24, data_len);
            // File name extensions
            for (size_t i = 0; i < name.size(); ++i) {
                size_t ne = i / 15;
                size_t ci = i % 15;
                out[(2 + ne) * 32] = deleted ? 0x41 : 0xC1;
                write_le16(out.data() + (2 + ne) * 32 + 2 + ci * 2, static_cast<uint8_t>(name[i]));
            }
            return out;
        };

        // Cluster 3: Allocation bitmap (mark clusters 2, 3, 4 allocated; clusters 10 & 11 FREE!)
        uint8_t ex_bmp[64]{};
        ex_bmp[0] = 0x07; // bit 0=clus2, bit 1=clus3, bit 2=clus4
        dev->write_bytes(clus_off(3), ex_bmp, sizeof(ex_bmp));

        // Cluster 2 (Root directory): Bitmap entry (0x81) + live dir "Videos" (clus 4) + deleted script "run_backup" (clus 10)
        std::vector<uint8_t> root_dir;
        {
            std::vector<uint8_t> bmp_ent(32, 0);
            bmp_ent[0] = 0x81;
            write_le32(bmp_ent.data() + 20, 3);
            write_le64(bmp_ent.data() + 24, sizeof(ex_bmp));
            root_dir.insert(root_dir.end(), bmp_ent.begin(), bmp_ent.end());
        }
        auto dir_vid = make_exfat_entry_set(false, true, true, 4, 4096, "Videos");
        auto del_sh = make_exfat_entry_set(true, false, true, 10, script_str.size(), "run_backup");
        root_dir.insert(root_dir.end(), dir_vid.begin(), dir_vid.end());
        root_dir.insert(root_dir.end(), del_sh.begin(), del_sh.end());
        dev->write_bytes(clus_off(2), root_dir.data(), root_dir.size());

        // Cluster 4 ("Videos" dir): deleted PDF "manual.pdf" at cluster 11
        auto del_pdf = make_exfat_entry_set(true, false, true, 11, pdf_bytes.size(), "manual.pdf");
        dev->write_bytes(clus_off(4), del_pdf.data(), del_pdf.size());

        // Write actual payloads at clusters 10 and 11
        dev->write_bytes(clus_off(10), script_str.data(), script_str.size());
        dev->write_bytes(clus_off(11), pdf_bytes.data(), pdf_bytes.size());

        ScanOptions opts;
        opts.scan_raw_carve = false;
        std::atomic<bool> cancel{false};
        auto res = RecoveryEngine::scan(dev, opts, nullptr, cancel);
        CHECK(res.detected_fs_type == "exfat");
        CHECK(res.files.size() == 2);

        bool got_sh = false, got_pdf = false;
        std::vector<const RecoveredFile*> to_rec;
        for (const auto& f : res.files) {
            if (f.full_path == "/run_backup" && f.detected_type.find("Shell Script") != std::string::npos &&
                !f.possibly_overwritten) got_sh = true;
            if (f.full_path == "/Videos/manual.pdf" && !f.possibly_overwritten) got_pdf = true;
            to_rec.push_back(&f);
        }
        CHECK(got_sh && got_pdf);

        auto sum = RecoveryEngine::recover_files(res, to_rec, (tmp_base / "exfat_out").string(), nullptr, cancel);
        CHECK(sum.recovered_files == 2 && sum.failed_files == 0);
        CHECK(read_file_bytes(tmp_base / "exfat_out/Videos/manual.pdf") == pdf_bytes);
        auto rsh = read_file_bytes(tmp_base / "exfat_out/run_backup");
        CHECK(std::string(rsh.begin(), rsh.end()) == script_str);
        std::cout << "  PASS: exFAT deleted extensionless script & nested PDF recovered byte-for-byte!\n";
    }

    fs::remove_all(tmp_base, ec);
}

} // namespace

class CountingMockBlockDevice final : public oer::BlockDevice {
public:
    explicit CountingMockBlockDevice(std::vector<uint8_t> data) : data_(std::move(data)) {}

    size_t read_at(uint64_t offset, void* buffer, size_t length) const override {
        read_calls.fetch_add(1, std::memory_order_relaxed);
        if (offset >= data_.size() || length == 0) return 0;
        size_t n = static_cast<size_t>(std::min<uint64_t>(length, data_.size() - offset));
        std::memcpy(buffer, data_.data() + offset, n);
        return n;
    }

    uint64_t size() const override { return data_.size(); }
    uint32_t sector_size() const override { return 512; }
    std::string path() const override { return "mock://counting"; }
    bool is_open() const override { return true; }

    mutable std::atomic<uint64_t> read_calls{0};

private:
    std::vector<uint8_t> data_;
};

static void test_raw_carver_zero_syscall_and_prefetch() {
    std::cout << "[TEST] RawCarver zero-block syscall elimination, cached container walks & async prefetch...\n";
    // 12 MiB mostly-zero image (3 x 4 MiB chunks, exercises async ChunkPrefetcher!)
    constexpr size_t kImgSize = 12 * 1024 * 1024;
    std::vector<uint8_t> img(kImgSize, 0);

    // 1. Place a valid PNG with 20 chunks at offset 1 MiB
    size_t png_off = 1 * 1024 * 1024;
    const uint8_t png_sig[8] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'};
    std::memcpy(img.data() + png_off, png_sig, 8);
    size_t p = png_off + 8;
    for (int i = 0; i < 20; ++i) {
        uint32_t clen = 64;
        img[p] = 0; img[p + 1] = 0; img[p + 2] = 0; img[p + 3] = static_cast<uint8_t>(clen);
        std::memcpy(img.data() + p + 4, (i == 0) ? "IHDR" : "IDAT", 4);
        p += 12 + clen;
    }
    std::memcpy(img.data() + p + 4, "IEND", 4);
    size_t expected_png_len = (p + 12) - png_off;

    // 2. Place an ISO 9660 image straddling the 4 MiB chunk boundary:
    //    iso_start = 4 MiB - 0x4000 (in chunk 0), PVD at +0x8000 = 4 MiB + 0x4000 (in chunk 1!)
    size_t iso_off = (4 * 1024 * 1024) - 0x4000;
    size_t pvd_off = iso_off + 0x8000;
    img[pvd_off] = 0x01;
    std::memcpy(img.data() + pvd_off + 1, "CD001\x01", 6);
    uint32_t vol_blocks = 128; // 128 * 2048 = 256 KiB
    uint16_t blk_sz = 2048;
    img[pvd_off + 80] = static_cast<uint8_t>(vol_blocks & 0xFF);
    img[pvd_off + 81] = static_cast<uint8_t>((vol_blocks >> 8) & 0xFF);
    img[pvd_off + 128] = static_cast<uint8_t>(blk_sz & 0xFF);
    img[pvd_off + 129] = static_cast<uint8_t>((blk_sz >> 8) & 0xFF);
    uint64_t expected_iso_len = static_cast<uint64_t>(vol_blocks) * blk_sz;

    // 3. Place another ISO 9660 fully inside chunk 2 (at 9 MiB)
    size_t iso2_off = 9 * 1024 * 1024;
    size_t pvd2_off = iso2_off + 0x8000;
    img[pvd2_off] = 0x01;
    std::memcpy(img.data() + pvd2_off + 1, "CD001\x01", 6);
    uint32_t vol_blocks2 = 64; // 128 KiB
    img[pvd2_off + 80] = static_cast<uint8_t>(vol_blocks2 & 0xFF);
    img[pvd2_off + 128] = static_cast<uint8_t>(blk_sz & 0xFF);
    img[pvd2_off + 129] = static_cast<uint8_t>((blk_sz >> 8) & 0xFF);

    CountingMockBlockDevice dev(std::move(img));
    oer::ScanOptions opts;
    opts.detect_text_without_ext = true;
    std::atomic<bool> cancel{false};
    auto carved = oer::RawCarver::scan(dev, 512, {}, {}, opts, 1, nullptr, nullptr, cancel);

    uint64_t calls = dev.read_calls.load();
    std::cout << "  -> 12 MiB @ 512B step (24,576 sectors): carved=" << carved.size()
              << " total read_at() calls=" << calls << "\n";

    // Previously 24,576 zero sectors fired ~24,000+ syscalls; now should be <= 8!
    CHECK(calls <= 8);

    bool found_png = false, found_iso1 = false, found_iso2 = false;
    for (const auto& f : carved) {
        if (f.primary_offset == png_off && f.size_bytes == expected_png_len && f.suggested_ext == ".png") {
            found_png = true;
        }
        if (f.primary_offset == iso_off && f.size_bytes == expected_iso_len && f.suggested_ext == ".iso") {
            found_iso1 = true;
        }
        if (f.primary_offset == iso2_off && f.size_bytes == 64ULL * 2048 && f.suggested_ext == ".iso") {
            found_iso2 = true;
        }
    }
    CHECK(found_png);
    CHECK(found_iso1);
    CHECK(found_iso2);
}

static void test_raw_carved_metadata_naming() {
    std::cout << "[TEST] RawCarver internal metadata filename extraction & clean fallbacks...\n";
    constexpr size_t kImgSize = 1024 * 1024; // 1 MiB
    std::vector<uint8_t> img(kImgSize, 0);

    // 1. GZIP with FNAME="db_backup.sql" at offset 4096
    {
        size_t off = 4096;
        uint8_t gz[] = {0x1F, 0x8B, 0x08, 0x08, 0, 0, 0, 0, 0, 0x03,
                        'd','b','_','b','a','c','k','u','p','.','s','q','l', 0,
                        0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0};
        std::memcpy(img.data() + off, gz, sizeof(gz));
    }

    // 2. PDF #1 with /Title (Quarterly Financial Report) at offset 16384
    {
        const char* pdf = "%PDF-1.7\n1 0 obj\n<< /Title (Quarterly Financial Report) >>\nendobj\n%%EOF\n";
        std::memcpy(img.data() + 16384, pdf, std::strlen(pdf));
    }

    // 3. PDF #2 with identical /Title to test automatic deduplication at offset 640 KiB
    {
        const char* pdf = "%PDF-1.7\n1 0 obj\n<< /Title (Quarterly Financial Report) >>\nendobj\n%%EOF\n";
        std::memcpy(img.data() + 640 * 1024, pdf, std::strlen(pdf));
    }

    // 4. Bare PNG (no metadata -> clean fallback Image_00001.png) at offset 49152
    {
        auto png = make_valid_png();
        std::memcpy(img.data() + 49152, png.data(), png.size());
    }

    // 5. MP3 with ID3v2.3 TPE1="Daft Punk" & TIT2="Voyager" at offset 65536
    {
        size_t off = 65536;
        std::vector<uint8_t> mp3;
        auto push_frame = [&](const char id[4], const std::string& val) {
            mp3.insert(mp3.end(), id, id + 4);
            uint32_t fsz = static_cast<uint32_t>(1 + val.size());
            mp3.push_back(static_cast<uint8_t>((fsz >> 24) & 0xFF));
            mp3.push_back(static_cast<uint8_t>((fsz >> 16) & 0xFF));
            mp3.push_back(static_cast<uint8_t>((fsz >> 8) & 0xFF));
            mp3.push_back(static_cast<uint8_t>(fsz & 0xFF));
            mp3.push_back(0); mp3.push_back(0);
            mp3.push_back(0x03); // UTF-8
            mp3.insert(mp3.end(), val.begin(), val.end());
        };
        mp3.insert(mp3.end(), {'I','D','3', 3, 0, 0, 0, 0, 0, 0});
        push_frame("TPE1", "Daft Punk");
        push_frame("TIT2", "Voyager");
        uint32_t tag_sz = static_cast<uint32_t>(mp3.size() - 10);
        mp3[6] = static_cast<uint8_t>((tag_sz >> 21) & 0x7F);
        mp3[7] = static_cast<uint8_t>((tag_sz >> 14) & 0x7F);
        mp3[8] = static_cast<uint8_t>((tag_sz >> 7) & 0x7F);
        mp3[9] = static_cast<uint8_t>(tag_sz & 0x7F);
        // Append minimal MPEG frame sync bytes
        mp3.insert(mp3.end(), {0xFF, 0xFB, 0x90, 0x00, 0x00, 0x00});
        std::memcpy(img.data() + off, mp3.data(), mp3.size());
    }

    // 6. JPEG with EXIF APP1 (Model="Canon EOS R5", DateTime="2026:07:14 15:30:22") at offset 81920
    {
        size_t off = 81920;
        std::vector<uint8_t> tiff(128, 0);
        tiff[0] = 'I'; tiff[1] = 'I';
        write_le16(tiff.data() + 2, 42);
        write_le32(tiff.data() + 4, 8); // IFD0 at 8
        write_le16(tiff.data() + 8, 2); // 2 entries
        // Entry 0: Model (0x0110), ASCII (2), len=13, offset=40
        write_le16(tiff.data() + 10, 0x0110);
        write_le16(tiff.data() + 12, 2);
        write_le32(tiff.data() + 14, 13);
        write_le32(tiff.data() + 18, 40);
        // Entry 1: DateTime (0x0132), ASCII (2), len=20, offset=60
        write_le16(tiff.data() + 22, 0x0132);
        write_le16(tiff.data() + 24, 2);
        write_le32(tiff.data() + 26, 20);
        write_le32(tiff.data() + 30, 60);
        std::memcpy(tiff.data() + 40, "Canon EOS R5\0", 13);
        std::memcpy(tiff.data() + 60, "2026:07:14 15:30:22\0", 20);

        std::vector<uint8_t> jpg = {0xFF, 0xD8, 0xFF, 0xE1};
        uint16_t seg_len = static_cast<uint16_t>(2 + 6 + tiff.size());
        jpg.push_back(static_cast<uint8_t>(seg_len >> 8));
        jpg.push_back(static_cast<uint8_t>(seg_len & 0xFF));
        const char exif_hdr[6] = {'E','x','i','f',0,0};
        jpg.insert(jpg.end(), exif_hdr, exif_hdr + 6);
        jpg.insert(jpg.end(), tiff.begin(), tiff.end());
        jpg.insert(jpg.end(), {0xFF, 0xDA, 0x00, 0x02, 0x11, 0x22, 0xFF, 0xD9});
        std::memcpy(img.data() + off, jpg.data(), jpg.size());
    }

    // 7. ISO 9660 with Volume Identifier "UBUNTU_24_04" starting at 256 KiB (PVD at +0x8000)
    {
        size_t iso_off = 256 * 1024;
        size_t pvd = iso_off + 0x8000;
        img[pvd] = 0x01;
        std::memcpy(img.data() + pvd + 1, "CD001\x01", 6);
        std::memset(img.data() + pvd + 40, ' ', 32);
        std::memcpy(img.data() + pvd + 40, "UBUNTU_24_04", 12);
        write_le32(img.data() + pvd + 80, 64);
        write_le16(img.data() + pvd + 128, 2048);
    }

    CountingMockBlockDevice dev(std::move(img));
    oer::ScanOptions opts;
    opts.detect_text_without_ext = false;
    std::atomic<bool> cancel{false};
    auto carved = oer::RawCarver::scan(dev, 4096, {}, {}, opts, 1, nullptr, nullptr, cancel);

    bool got_gz = false, got_pdf1 = false, got_pdf2 = false, got_png = false,
         got_mp3 = false, got_jpg = false, got_iso = false;
    for (const auto& f : carved) {
        std::cout << "  -> carved name: " << f.name << " (" << f.detected_type << ")\n";
        if (f.name == "db_backup.sql.gz") got_gz = true;
        if (f.name == "Quarterly_Financial_Report.pdf") got_pdf1 = true;
        if (f.name == "Quarterly_Financial_Report_2.pdf") got_pdf2 = true;
        if (f.name == "Image_00001.png") got_png = true;
        if (f.name == "Daft_Punk_-_Voyager.mp3") got_mp3 = true;
        if (f.name == "IMG_2026-07-14_15-30-22_Canon_EOS_R5.jpg") got_jpg = true;
        if (f.name == "UBUNTU_24_04.iso") got_iso = true;
    }
    CHECK(got_gz);
    CHECK(got_pdf1);
    CHECK(got_pdf2);
    CHECK(got_png);
    CHECK(got_mp3);
    CHECK(got_jpg);
    CHECK(got_iso);
    std::cout << "  PASS: All internal metadata carved filenames & deduplicated fallbacks verified!\n";
}

int main() {
    test_path_sanitization();
    test_terabyte_raw_size_recognition();
    test_real_ext4_image_and_raw_carving();
    test_ntfs_and_exfat_recovery();
    test_bad_sector_tolerance_and_fat32();
    test_raw_carver_zero_syscall_and_prefetch();
    test_raw_carved_metadata_naming();
    std::cout << "\nALL TESTS PASSED SUCCESSFULLY!\n";
    return 0;
}
