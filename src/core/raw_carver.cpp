// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/raw_carver.hpp"
#include "core/endian_utils.hpp"
#include "core/file_signatures.hpp"

#include <algorithm>
#include <cctype>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string_view>
#include <thread>
#include <unordered_map>

namespace oer {

namespace {

inline bool is_block_alloc(const std::vector<uint8_t>& bmp, uint64_t blk) {
    if (bmp.empty()) return false;
    uint64_t idx = blk >> 3;
    if (idx >= bmp.size()) return false;
    return (bmp[idx] & (1u << (blk & 7u))) != 0;
}

inline bool is_all_zero(const uint8_t* p, size_t n) {
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t w = 0;
        std::memcpy(&w, p + i, 8);
        if (w != 0) return false;
    }
    for (; i < n; ++i) {
        if (p[i] != 0) return false;
    }
    return true;
}

// Lightweight read-only BlockDevice wrapper serving container size parsers directly from the
// already-loaded 4 MiB scan buffer plus a 64 KiB rolling read-ahead cache for small sequential
// walks (PNG chunks, MP4 boxes, TAR headers, GIF sub-blocks, ZIP records) — eliminates
// thousands of tiny per-header syscalls.
class CachedWindowBlockDevice final : public BlockDevice {
public:
    explicit CachedWindowBlockDevice(const BlockDevice& base) : base_(base) {}

    void set_chunk(uint64_t off, const uint8_t* data, size_t len) {
        chunk_off_ = off;
        chunk_ptr_ = data;
        chunk_len_ = len;
    }

    size_t read_at(uint64_t offset, void* buffer, size_t length) const override {
        if (!buffer || length == 0 || offset >= base_.size()) return 0;
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(length, base_.size() - offset));

        // Fast path 1: completely inside the active 4 MiB scan chunk (zero syscalls)
        if (chunk_ptr_ && offset >= chunk_off_ &&
            offset - chunk_off_ <= chunk_len_ &&
            to_read <= chunk_len_ - static_cast<size_t>(offset - chunk_off_)) {
            std::memcpy(buffer, chunk_ptr_ + (offset - chunk_off_), to_read);
            return to_read;
        }

        // Fast path 2: completely inside the 64 KiB rolling aux cache (zero syscalls)
        if (aux_len_ > 0 && offset >= aux_off_ &&
            offset - aux_off_ <= aux_len_ &&
            to_read <= aux_len_ - static_cast<size_t>(offset - aux_off_)) {
            std::memcpy(buffer, aux_buf_.data() + (offset - aux_off_), to_read);
            return to_read;
        }

        // Fast path 3: small read miss -> refill 64 KiB rolling cache in one syscall
        constexpr size_t kAuxSize = 65536;
        if (to_read <= kAuxSize / 2) {
            if (aux_buf_.size() < kAuxSize) aux_buf_.resize(kAuxSize);
            size_t want = static_cast<size_t>(std::min<uint64_t>(kAuxSize, base_.size() - offset));
            size_t got = base_.read_at(offset, aux_buf_.data(), want);
            aux_off_ = offset;
            aux_len_ = got;
            size_t copy = std::min(to_read, got);
            if (copy > 0) std::memcpy(buffer, aux_buf_.data(), copy);
            return copy;
        }

        return base_.read_at(offset, buffer, to_read);
    }

    uint64_t size() const override { return base_.size(); }
    uint32_t sector_size() const override { return base_.sector_size(); }
    std::string path() const override { return base_.path(); }
    bool is_open() const override { return base_.is_open(); }

private:
    const BlockDevice& base_;
    uint64_t chunk_off_ = 0;
    const uint8_t* chunk_ptr_ = nullptr;
    size_t chunk_len_ = 0;

    mutable std::vector<uint8_t> aux_buf_;
    mutable uint64_t aux_off_ = 0;
    mutable size_t aux_len_ = 0;
};

// Double-buffered background chunk prefetcher: overlaps the next 4 MiB sequential disk read
// with CPU signature scanning of the current chunk.
class ChunkPrefetcher {
public:
    ChunkPrefetcher(const BlockDevice& dev,
                    size_t chunk_size,
                    const ReadToleranceOptions& tolerance,
                    const std::atomic<bool>& cancel_flag,
                    bool enable_async)
        : dev_(dev),
          chunk_size_(chunk_size),
          tolerance_(tolerance),
          cancel_flag_(cancel_flag),
          async_enabled_(enable_async) {
        if (async_enabled_) {
            buf_.resize(chunk_size_);
            worker_ = std::thread([this]() { worker_loop(); });
        }
    }

    ~ChunkPrefetcher() {
        if (worker_.joinable()) {
            {
                std::lock_guard<std::mutex> lk(mu_);
                stop_ = true;
            }
            cv_.notify_all();
            worker_.join();
        }
    }

    // Request prefetch of [off, off + len) in the background (non-blocking)
    void prefetch(uint64_t off, size_t len) {
        if (!async_enabled_ || len == 0 || cancel_flag_.load(std::memory_order_relaxed)) return;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (busy_ || (has_result_ && res_off_ == off && res_len_ == len)) return;
            req_off_ = off;
            req_len_ = len;
            has_request_ = true;
            has_result_ = false;
            busy_ = true;
        }
        cv_.notify_one();
    }

    // Obtain chunk [off, off + len) into `out_buf` (swapping in O(1) on prefetch hit)
    size_t read_chunk(uint64_t off, size_t len, std::vector<uint8_t>& out_buf, ReadErrorStats& err_out) {
        if (!async_enabled_) {
            if (out_buf.size() < len) out_buf.resize(len);
            return dev_.read_tolerant(off, out_buf.data(), len, tolerance_, &err_out, &cancel_flag_);
        }

        {
            std::unique_lock<std::mutex> lk(mu_);
            cv_.wait(lk, [this]() { return !busy_; });
            if (has_result_ && res_off_ == off && res_len_ == len) {
                out_buf.swap(buf_);
                size_t got = res_got_;
                err_out.bad_regions += res_err_.bad_regions;
                err_out.unreadable_bytes += res_err_.unreadable_bytes;
                has_result_ = false;
                if (buf_.size() < chunk_size_) buf_.resize(chunk_size_);
                return got;
            }
            // Cache miss (e.g., first chunk or jumped past a large carved file): discard stale prefetch
            has_result_ = false;
        }

        if (out_buf.size() < len) out_buf.resize(len);
        return dev_.read_tolerant(off, out_buf.data(), len, tolerance_, &err_out, &cancel_flag_);
    }

private:
    void worker_loop() {
        while (true) {
            uint64_t off = 0;
            size_t len = 0;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [this]() { return stop_ || has_request_; });
                if (stop_) return;
                off = req_off_;
                len = req_len_;
                has_request_ = false;
            }

            if (buf_.size() < len) buf_.resize(len);
            ReadErrorStats local_err{};
            size_t got = 0;
            if (!cancel_flag_.load(std::memory_order_relaxed)) {
                got = dev_.read_tolerant(off, buf_.data(), len, tolerance_, &local_err, &cancel_flag_);
            }

            {
                std::lock_guard<std::mutex> lk(mu_);
                res_off_ = off;
                res_len_ = len;
                res_got_ = got;
                res_err_ = local_err;
                has_result_ = true;
                busy_ = false;
            }
            cv_.notify_one();
        }
    }

    const BlockDevice& dev_;
    size_t chunk_size_ = 0;
    ReadToleranceOptions tolerance_;
    const std::atomic<bool>& cancel_flag_;
    bool async_enabled_ = false;

    std::mutex mu_;
    std::condition_variable cv_;
    std::thread worker_;
    bool stop_ = false;
    bool has_request_ = false;
    bool busy_ = false;
    bool has_result_ = false;
    uint64_t req_off_ = 0;
    size_t req_len_ = 0;
    uint64_t res_off_ = 0;
    size_t res_len_ = 0;
    size_t res_got_ = 0;
    ReadErrorStats res_err_{};
    std::vector<uint8_t> buf_;
};

// ---------- 64-bit Container Size Calculators (Support Bytes to Terabytes!) ----------

// 1. ISO BMFF (MP4 / MOV / M4V / M4A / HEIC / AVIF) — supports 64-bit largesize boxes!
uint64_t size_iso_bmff(const BlockDevice& dev, uint64_t start, uint64_t max_len, bool& exact) {
    uint64_t pos = 0;
    uint8_t hdr[16];
    int box_count = 0;
    bool saw_media_or_moov = false;

    while (pos + 8 <= max_len && box_count < 4096) {
        size_t need = (pos + 16 <= max_len) ? 16 : 8;
        if (!dev.read_exact(start + pos, hdr, need)) break;

        uint32_t sz32 = read_be32(hdr);
        // Validate 4CC box type (printable ASCII)
        bool valid_4cc = true;
        for (int i = 4; i < 8; ++i) {
            uint8_t c = hdr[i];
            if (c < 0x20 || c > 0x7E) { valid_4cc = false; break; }
        }
        if (!valid_4cc) break;

        uint64_t box_len = sz32;
        if (sz32 == 1) {
            if (need < 16) break;
            box_len = read_be64(hdr + 8); // Full 64-bit multi-TB box size!
            if (box_len < 16) break;
        } else if (sz32 == 0) {
            // Extends to end of file/media
            if (box_count > 0) {
                exact = false;
                return max_len;
            }
            break;
        } else if (sz32 < 8) {
            break;
        }

        if (pos + box_len > max_len) {
            // Truncated at device boundary
            pos = max_len;
            exact = false;
            return pos;
        }

        if (std::memcmp(hdr + 4, "moov", 4) == 0 ||
            std::memcmp(hdr + 4, "mdat", 4) == 0 ||
            std::memcmp(hdr + 4, "meta", 4) == 0) {
            saw_media_or_moov = true;
        }

        pos += box_len;
        ++box_count;
    }

    if (box_count >= 2 && saw_media_or_moov) {
        exact = true;
        return pos;
    }
    return 0;
}

// 2. EBML / Matroska (MKV / WebM) — supports 64-bit VINT Segment sizes!
bool read_ebml_vint(const uint8_t* p, size_t avail, uint64_t& val_out, size_t& len_out, bool mask_marker) {
    if (avail == 0 || p[0] == 0) return false;
    uint8_t first = p[0];
    size_t width = 1;
    uint8_t mask = 0x80;
    while (width <= 8 && (first & mask) == 0) {
        mask >>= 1;
        ++width;
    }
    if (width > 8 || width > avail) return false;

    uint64_t v = mask_marker ? static_cast<uint64_t>(first & (mask - 1)) : static_cast<uint64_t>(first);
    for (size_t i = 1; i < width; ++i) {
        v = (v << 8) | p[i];
    }
    val_out = v;
    len_out = width;
    return true;
}

uint64_t size_ebml(const BlockDevice& dev, uint64_t start, uint64_t max_len, bool& exact) {
    uint8_t buf[32];
    if (max_len < 16 || !dev.read_exact(start, buf, std::min<uint64_t>(sizeof(buf), max_len))) return 0;

    // Element 1: EBML Header (0x1A45DFA3)
    if (buf[0] != 0x1A || buf[1] != 0x45 || buf[2] != 0xDF || buf[3] != 0xA3) return 0;
    uint64_t hdr_size = 0;
    size_t vint_len = 0;
    if (!read_ebml_vint(buf + 4, sizeof(buf) - 4, hdr_size, vint_len, true)) return 0;
    uint64_t seg_pos = 4 + vint_len + hdr_size;
    if (seg_pos + 12 > max_len) return 0;

    // Element 2: Segment (0x18538067)
    uint8_t seg_hdr[16];
    if (!dev.read_exact(start + seg_pos, seg_hdr, 12)) return 0;
    if (seg_hdr[0] != 0x18 || seg_hdr[1] != 0x53 || seg_hdr[2] != 0x80 || seg_hdr[3] != 0x67) {
        return 0;
    }
    uint64_t seg_size = 0;
    size_t seg_vint_len = 0;
    if (!read_ebml_vint(seg_hdr + 4, 8, seg_size, seg_vint_len, true)) return 0;

    // Check for "unknown size" (all 1s in VINT data bits)
    uint64_t unknown_sentinel = (1ULL << (7 * seg_vint_len)) - 1ULL;
    if (seg_size == unknown_sentinel || seg_size == 0) {
        exact = false;
        return 0; // Fall back to stream scan
    }

    uint64_t total = seg_pos + 4 + seg_vint_len + seg_size;
    if (total <= max_len) {
        exact = true;
        return total;
    }
    exact = false;
    return max_len;
}

// 3. 7-Zip (.7z) — exact 64-bit size stored right in the 32-byte header!
uint64_t size_7z(const uint8_t* head, size_t head_len, uint64_t max_len, bool& exact) {
    if (head_len < 32) return 0;
    uint64_t next_hdr_off = read_le64(head + 12);
    uint64_t next_hdr_sz = read_le64(head + 20);
    if (next_hdr_sz == 0) return 0;
    if (next_hdr_off > max_len || next_hdr_sz > max_len) return 0;
    uint64_t total = 32ULL + next_hdr_off + next_hdr_sz;
    if (total <= max_len) {
        exact = true;
        return total;
    }
    return 0;
}

// 4. SQLite 3 — exact size from page_size * page_count!
uint64_t size_sqlite(const uint8_t* head, size_t head_len, uint64_t max_len, bool& exact) {
    if (head_len < 32) return 0;
    uint32_t page_sz = read_be16(head + 16);
    if (page_sz == 1) page_sz = 65536;
    if (page_sz < 512 || (page_sz & (page_sz - 1)) != 0) return 0;
    uint32_t page_cnt = read_be32(head + 28);
    if (page_cnt == 0) return 0;
    uint64_t total = static_cast<uint64_t>(page_sz) * static_cast<uint64_t>(page_cnt);
    if (total <= max_len) {
        exact = true;
        return total;
    }
    return 0;
}

// 5. RIFF (AVI / WAV / WebP) — handles OpenDML AVIX super-chunks for >4GB AVI!
uint64_t size_riff(const BlockDevice& dev, uint64_t start, uint64_t max_len, bool& exact) {
    uint8_t hdr[12];
    if (max_len < 12 || !dev.read_exact(start, hdr, 12)) return 0;
    uint64_t pos = 0;
    int chunks = 0;

    while (pos + 12 <= max_len && chunks < 2048) {
        if (!dev.read_exact(start + pos, hdr, 12)) break;
        if (std::memcmp(hdr, "RIFF", 4) != 0) break;
        if (chunks > 0 && std::memcmp(hdr + 8, "AVIX", 4) != 0) break;
        uint32_t sz = read_le32(hdr + 4);
        if (sz < 4) break;
        uint64_t chunk_total = 8ULL + sz;
        if (chunk_total & 1ULL) ++chunk_total; // RIFF chunks are word-aligned
        if (pos + chunk_total > max_len) {
            exact = false;
            return max_len;
        }
        pos += chunk_total;
        ++chunks;
        // Only AVI continues with AVIX RIFF chunks
        if (chunks == 1 && std::memcmp(hdr + 8, "AVI ", 4) != 0) break;
    }

    if (pos >= 12) {
        exact = true;
        return pos;
    }
    return 0;
}

// 6. PNG — walks chunks directly to IEND!
uint64_t size_png(const BlockDevice& dev, uint64_t start, uint64_t max_len, bool& exact) {
    uint64_t pos = 8;
    uint8_t chdr[8];
    int chunks = 0;
    while (pos + 12 <= max_len && chunks < 65536) {
        if (!dev.read_exact(start + pos, chdr, 8)) return 0;
        uint32_t clen = read_be32(chdr);
        for (int i = 4; i < 8; ++i) {
            if (!std::isalpha(chdr[i])) return 0;
        }
        uint64_t next = pos + 12ULL + clen;
        if (next > max_len) return 0;
        if (std::memcmp(chdr + 4, "IEND", 4) == 0 && clen == 0) {
            exact = true;
            return next;
        }
        pos = next;
        ++chunks;
    }
    return 0;
}

// 7. BMP — exact size in header
uint64_t size_bmp(const uint8_t* head, size_t head_len, uint64_t max_len, bool& exact) {
    if (head_len < 26) return 0;
    uint32_t fsz = read_le32(head + 2);
    uint32_t data_off = read_le32(head + 10);
    if (fsz >= 54 && data_off < fsz && fsz <= max_len) {
        exact = true;
        return fsz;
    }
    return 0;
}

// 8. TAR (ustar) — supports octal AND GNU base-256 64-bit sizes (multi-TB TARs!)
bool parse_tar_member_size(const uint8_t* field12, uint64_t& out) {
    if (field12[0] & 0x80) {
        // GNU base-256 big-endian (handles >8 GB members up to exabytes!)
        uint64_t val = 0;
        for (int i = 4; i < 12; ++i) {
            val = (val << 8) | field12[i];
        }
        out = val;
        return true;
    }
    uint64_t val = 0;
    bool any = false;
    for (int i = 0; i < 12; ++i) {
        uint8_t c = field12[i];
        if (c == 0 || c == ' ') {
            if (any) break;
            continue;
        }
        if (c < '0' || c > '7') return false;
        val = (val << 3) | static_cast<uint64_t>(c - '0');
        any = true;
    }
    out = val;
    return any;
}

uint64_t size_tar(const BlockDevice& dev, uint64_t start, uint64_t max_len, bool& exact) {
    uint64_t pos = 0;
    uint8_t blk[512];
    int members = 0;
    int zero_blocks = 0;

    while (pos + 512 <= max_len && members < 1000000) {
        if (!dev.read_exact(start + pos, blk, 512)) break;
        if (is_all_zero(blk, 512)) {
            pos += 512;
            ++zero_blocks;
            if (zero_blocks >= 2) {
                exact = true;
                return pos;
            }
            continue;
        }
        zero_blocks = 0;
        if (std::memcmp(blk + 257, "ustar", 5) != 0) {
            break;
        }
        uint64_t msz = 0;
        if (!parse_tar_member_size(blk + 124, msz)) break;
        uint64_t padded = (msz + 511ULL) & ~511ULL;
        if (pos + 512ULL + padded > max_len) {
            exact = false;
            return max_len;
        }
        pos += 512ULL + padded;
        ++members;
    }
    if (members > 0) {
        exact = false;
        return pos;
    }
    return 0;
}

// 9. ELF32 / ELF64 — exact binary size from program & section headers!
uint64_t size_elf(const BlockDevice& dev, uint64_t start, uint64_t max_len,
                  const uint8_t* head, size_t head_len, bool& exact) {
    if (head_len < 64) return 0;
    bool is64 = (head[4] == 2);
    bool is_le = (head[5] == 1);
    if (!is_le) return 0; // Handle little-endian x86/x86_64/ARM64

    uint64_t max_end = is64 ? 64 : 52;
    uint64_t phoff = is64 ? read_le64(head + 32) : read_le32(head + 28);
    uint64_t shoff = is64 ? read_le64(head + 40) : read_le32(head + 32);
    uint16_t phentsize = is64 ? read_le16(head + 54) : read_le16(head + 42);
    uint16_t phnum = is64 ? read_le16(head + 56) : read_le16(head + 44);
    uint16_t shentsize = is64 ? read_le16(head + 58) : read_le16(head + 46);
    uint16_t shnum = is64 ? read_le16(head + 60) : read_le16(head + 48);

    if (phoff > 0 && phnum > 0 && phentsize >= (is64 ? 56 : 32) && phnum < 1024) {
        uint64_t pht_end = phoff + static_cast<uint64_t>(phnum) * phentsize;
        if (pht_end <= max_len) {
            max_end = std::max(max_end, pht_end);
            std::vector<uint8_t> pht(static_cast<size_t>(phnum) * phentsize);
            if (dev.read_exact(start + phoff, pht.data(), pht.size())) {
                for (uint16_t i = 0; i < phnum; ++i) {
                    const uint8_t* p = pht.data() + static_cast<size_t>(i) * phentsize;
                    uint64_t p_off = is64 ? read_le64(p + 8) : read_le32(p + 4);
                    uint64_t p_fsz = is64 ? read_le64(p + 32) : read_le32(p + 16);
                    if (p_off + p_fsz <= max_len) {
                        max_end = std::max(max_end, p_off + p_fsz);
                    }
                }
            }
        }
    }

    if (shoff > 0 && shnum > 0 && shentsize >= (is64 ? 64 : 40) && shnum < 4096) {
        uint64_t sht_end = shoff + static_cast<uint64_t>(shnum) * shentsize;
        if (sht_end <= max_len) {
            max_end = std::max(max_end, sht_end);
            std::vector<uint8_t> sht(static_cast<size_t>(shnum) * shentsize);
            if (dev.read_exact(start + shoff, sht.data(), sht.size())) {
                for (uint16_t i = 0; i < shnum; ++i) {
                    const uint8_t* s = sht.data() + static_cast<size_t>(i) * shentsize;
                    uint32_t sh_type = read_le32(s + 4);
                    if (sh_type == 8) continue; // SHT_NOBITS (.bss occupies no file space)
                    uint64_t s_off = is64 ? read_le64(s + 24) : read_le32(s + 16);
                    uint64_t s_sz = is64 ? read_le64(s + 32) : read_le32(s + 20);
                    if (s_off + s_sz <= max_len) {
                        max_end = std::max(max_end, s_off + s_sz);
                    }
                }
            }
        }
    }

    if (max_end > 64) {
        exact = true;
        return max_end;
    }
    return 0;
}

// 10. JPEG — streams segments and entropy scan to EOI (0xFFD9)
uint64_t size_jpeg(const BlockDevice& dev, uint64_t start, uint64_t max_len, bool& exact) {
    uint64_t pos = 2;
    uint8_t seg[4];
    bool in_scan = false;

    while (pos + 2 <= max_len && !in_scan) {
        if (!dev.read_exact(start + pos, seg, 2)) return 0;
        if (seg[0] != 0xFF) return 0;
        while (seg[1] == 0xFF && pos + 2 <= max_len) {
            ++pos;
            if (!dev.read_exact(start + pos, seg, 2)) return 0;
        }
        uint8_t marker = seg[1];
        pos += 2;
        if (marker == 0xD9) { exact = true; return pos; } // EOI
        if (marker == 0xD8 || (marker >= 0xD0 && marker <= 0xD7) || marker == 0x01) continue;
        if (pos + 2 > max_len) return 0;
        if (!dev.read_exact(start + pos, seg, 2)) return 0;
        uint16_t len = read_be16(seg);
        if (len < 2 || pos + len > max_len) return 0;
        pos += len;
        if (marker == 0xDA) in_scan = true; // Start of Scan
    }

    if (!in_scan) return 0;

    // Stream entropy-coded image data in 256 KiB chunks looking for FFD9
    constexpr size_t kChunk = 256 * 1024;
    std::vector<uint8_t> buf(kChunk);
    uint64_t limit = std::min<uint64_t>(max_len, 256ULL * 1024 * 1024); // Single JPEG <= 256 MiB
    uint8_t prev = 0;

    while (pos < limit) {
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(kChunk, limit - pos));
        size_t got = dev.read_at(start + pos, buf.data(), to_read);
        if (got == 0) break;

        for (size_t i = 0; i < got; ++i) {
            uint8_t b = buf[i];
            if (prev == 0xFF && b == 0xD9) {
                exact = true;
                return pos + i + 1;
            }
            prev = b;
        }
        pos += got;
    }
    return 0;
}

// 11. PDF — streams forward looking for %%EOF (supports multi-GB PDFs!)
uint64_t size_pdf(const BlockDevice& dev, uint64_t start, uint64_t max_len, bool& exact) {
    constexpr size_t kChunk = 512 * 1024;
    std::vector<uint8_t> buf(kChunk + 16);
    uint64_t pos = 0;
    uint64_t last_eof_end = 0;
    size_t overlap = 0;
    uint64_t scan_limit = std::min<uint64_t>(max_len, 4ULL * 1024 * 1024 * 1024);

    while (pos < scan_limit) {
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(kChunk, scan_limit - pos));
        size_t got = dev.read_at(start + pos, buf.data() + overlap, to_read);
        if (got == 0) break;

        size_t total = overlap + got;
        for (size_t i = 0; i + 5 <= total; ++i) {
            if (std::memcmp(buf.data() + i, "%%EOF", 5) == 0) {
                uint64_t eof_end = (pos - overlap) + i + 5;
                if (i + 5 < total && (buf[i + 5] == '\r' || buf[i + 5] == '\n')) ++eof_end;
                if (i + 6 < total && buf[i + 5] == '\r' && buf[i + 6] == '\n') ++eof_end;
                last_eof_end = eof_end;
            }
        }

        // If we already found %%EOF and hit trailing zeros or next block beyond it, stop cleanly
        if (last_eof_end > 0) {
            uint64_t chunk_end = pos + got;
            if (chunk_end >= last_eof_end + 4096) {
                exact = true;
                return last_eof_end;
            }
        }

        overlap = std::min<size_t>(total, 8);
        std::memmove(buf.data(), buf.data() + total - overlap, overlap);
        pos += got;
    }

    if (last_eof_end > 0) {
        exact = true;
        return last_eof_end;
    }
    return 0;
}

// 12. ZIP & ZIP64 — walks local headers (jumping over multi-GB/TB compressed streams!)
//     and parses Central Directory + EOCD / ZIP64 EOCD!
uint64_t size_zip(const BlockDevice& dev, uint64_t start, uint64_t max_len, bool& exact) {
    uint64_t pos = 0;
    uint8_t hdr[30];
    int entries = 0;
    bool hit_data_descriptor = false;

    while (pos + 30 <= max_len && entries < 1000000) {
        if (!dev.read_exact(start + pos, hdr, 30)) break;
        uint32_t sig = read_le32(hdr);

        if (sig == 0x04034B50U) { // Local file header PK\x03\x04
            uint16_t flags = read_le16(hdr + 6);
            uint64_t comp_sz = read_le32(hdr + 18);
            uint16_t name_len = read_le16(hdr + 26);
            uint16_t extra_len = read_le16(hdr + 28);

            // Check for ZIP64 extended information extra field (0x0001)
            if (comp_sz == 0xFFFFFFFFULL && extra_len >= 12 && pos + 30 + name_len + extra_len <= max_len) {
                std::vector<uint8_t> extra(extra_len);
                if (dev.read_exact(start + pos + 30 + name_len, extra.data(), extra_len)) {
                    size_t ep = 0;
                    while (ep + 4 <= extra_len) {
                        uint16_t eid = read_le16(extra.data() + ep);
                        uint16_t esz = read_le16(extra.data() + ep + 2);
                        if (eid == 0x0001 && ep + 4 + esz <= extra_len && esz >= 16) {
                            // ZIP64 extra field: uncompressed(8), compressed(8)
                            comp_sz = read_le64(extra.data() + ep + 12);
                            break;
                        }
                        ep += 4 + esz;
                    }
                }
            }

            if ((flags & 0x08) && comp_sz == 0) {
                hit_data_descriptor = true;
                break; // Switch to streaming EOCD scan
            }

            uint64_t next = pos + 30ULL + name_len + extra_len + comp_sz;
            if (next > max_len) break;
            pos = next;
            ++entries;
        } else if (sig == 0x02014B50U) { // Central Directory header PK\x01\x02
            uint8_t cd[46];
            if (pos + 46 > max_len || !dev.read_exact(start + pos, cd, 46)) break;
            uint16_t nlen = read_le16(cd + 28);
            uint16_t elen = read_le16(cd + 30);
            uint16_t clen = read_le16(cd + 32);
            pos += 46ULL + nlen + elen + clen;
        } else if (sig == 0x06064B50U) { // ZIP64 EOCD record
            uint8_t z64[56];
            if (pos + 12 > max_len || !dev.read_exact(start + pos, z64, 12)) break;
            uint64_t rec_sz = read_le64(z64 + 4);
            pos += 12ULL + rec_sz;
        } else if (sig == 0x07064B50U) { // ZIP64 EOCD locator
            pos += 20;
        } else if (sig == 0x06054B50U) { // End of Central Directory PK\x05\x06
            uint8_t eocd[22];
            if (pos + 22 > max_len || !dev.read_exact(start + pos, eocd, 22)) break;
            uint16_t comment_len = read_le16(eocd + 20);
            uint64_t end = pos + 22ULL + comment_len;
            if (end <= max_len) {
                exact = true;
                return end;
            }
            break;
        } else {
            break;
        }
    }

    // Fallback: stream forward looking for EOCD (PK\x05\x06) when streaming data descriptors were used
    if (hit_data_descriptor || entries > 0) {
        constexpr size_t kChunk = 1024 * 1024;
        std::vector<uint8_t> buf(kChunk + 32);
        uint64_t scan_pos = pos;
        uint64_t scan_limit = std::min<uint64_t>(max_len, pos + 2ULL * 1024 * 1024 * 1024);
        size_t overlap = 0;

        while (scan_pos < scan_limit) {
            size_t to_read = static_cast<size_t>(std::min<uint64_t>(kChunk, scan_limit - scan_pos));
            size_t got = dev.read_at(start + scan_pos, buf.data() + overlap, to_read);
            if (got == 0) break;
            size_t total = overlap + got;
            for (size_t i = 0; i + 22 <= total; ++i) {
                if (buf[i] == 'P' && buf[i + 1] == 'K' && buf[i + 2] == 5 && buf[i + 3] == 6) {
                    uint16_t comment_len = read_le16(buf.data() + i + 20);
                    uint64_t cand_end = (scan_pos - overlap) + i + 22ULL + comment_len;
                    if (cand_end <= max_len) {
                        exact = true;
                        return cand_end;
                    }
                }
            }
            overlap = std::min<size_t>(total, 24);
            std::memmove(buf.data(), buf.data() + total - overlap, overlap);
            scan_pos += got;
        }
    }
    return 0;
}

// 13. OGG (Vorbis / Opus / Theora) — walks pages until EOS flag (0x04)!
uint64_t size_ogg(const BlockDevice& dev, uint64_t start, uint64_t max_len, bool& exact) {
    uint64_t pos = 0;
    uint8_t hdr[27];
    uint8_t seg_table[255];
    int pages = 0;
    bool saw_eos = false;

    while (pos + 27 <= max_len && pages < 500000) {
        if (!dev.read_exact(start + pos, hdr, 27)) break;
        if (std::memcmp(hdr, "OggS", 4) != 0) break;
        uint8_t htype = hdr[5];
        uint8_t nsegs = hdr[26];
        if (pos + 27 + nsegs > max_len) break;
        if (nsegs > 0 && !dev.read_exact(start + pos + 27, seg_table, nsegs)) break;

        uint64_t body_len = 0;
        for (uint8_t i = 0; i < nsegs; ++i) body_len += seg_table[i];
        uint64_t next = pos + 27ULL + nsegs + body_len;
        if (next > max_len) break;
        pos = next;
        ++pages;
        if (htype & 0x04) {
            saw_eos = true;
            // Peek if another logical stream follows immediately
            uint8_t peek[4];
            if (pos + 4 > max_len || !dev.read_exact(start + pos, peek, 4) ||
                std::memcmp(peek, "OggS", 4) != 0) {
                break;
            }
        }
    }
    if (pages > 0 && saw_eos) {
        exact = true;
        return pos;
    }
    return 0;
}

// 14. GIF87a / GIF89a — walks blocks to trailer 0x3B
uint64_t size_gif(const BlockDevice& dev, uint64_t start, uint64_t max_len, bool& exact) {
    uint8_t hdr[13];
    if (max_len < 14 || !dev.read_exact(start, hdr, 13)) return 0;
    uint64_t pos = 13;
    uint8_t packed = hdr[10];
    if (packed & 0x80) {
        uint64_t gct = 3ULL * (1ULL << ((packed & 0x07) + 1));
        pos += gct;
    }

    auto skip_subblocks = [&]() -> bool {
        uint8_t sz = 0;
        while (pos < max_len) {
            if (!dev.read_exact(start + pos, &sz, 1)) return false;
            ++pos;
            if (sz == 0) return true;
            pos += sz;
            if (pos > max_len) return false;
        }
        return false;
    };

    int guard = 0;
    while (pos < max_len && guard++ < 100000) {
        uint8_t intro = 0;
        if (!dev.read_exact(start + pos, &intro, 1)) return 0;
        ++pos;
        if (intro == 0x3B) { // GIF Trailer
            exact = true;
            return pos;
        } else if (intro == 0x21) { // Extension
            if (pos >= max_len) return 0;
            ++pos; // label
            if (!skip_subblocks()) return 0;
        } else if (intro == 0x2C) { // Image Descriptor
            uint8_t idesc[9];
            if (pos + 9 > max_len || !dev.read_exact(start + pos, idesc, 9)) return 0;
            pos += 9;
            if (idesc[8] & 0x80) {
                pos += 3ULL * (1ULL << ((idesc[8] & 0x07) + 1));
            }
            if (pos >= max_len) return 0;
            ++pos; // LZW min code size
            if (!skip_subblocks()) return 0;
        } else {
            return 0;
        }
    }
    return 0;
}

// 15. ISO 9660 — Primary Volume Descriptor (\x01CD001\x01) appears at +0x8000 after 32 KiB zero area;
// detected directly in-buffer inside RawCarver::scan() with zero syscalls on zero blocks.

// 16. QCOW2 — compute physical allocated extent of virtual disk image (up to TB!)
uint64_t size_qcow2(const uint8_t* head, size_t head_len, uint64_t max_len, bool& exact) {
    if (head_len < 72) return 0;
    uint32_t cluster_bits = read_be32(head + 20);
    uint64_t virt_size = read_be64(head + 24);
    if (cluster_bits < 9 || cluster_bits > 21 || virt_size == 0) return 0;
    // Use bounded virtual size if it fits within remaining device
    exact = false;
    return std::min<uint64_t>(virt_size, max_len);
}

// 17. Extensionless Plain Text / Script — scan contiguous printable text blocks
uint64_t size_text_stream(const BlockDevice& dev,
                          uint64_t start,
                          uint64_t max_len,
                          uint32_t block_size,
                          const std::vector<uint8_t>& alloc_bmp,
                          bool skip_alloc,
                          bool& exact) {
    std::vector<uint8_t> blk(block_size);
    uint64_t pos = 0;
    uint64_t cap = std::min<uint64_t>(max_len, 64ULL * 1024 * 1024);

    while (pos < cap) {
        uint64_t abs_blk = (start + pos) / block_size;
        if (pos > 0 && skip_alloc && is_block_alloc(alloc_bmp, abs_blk)) break;

        size_t to_read = static_cast<size_t>(std::min<uint64_t>(block_size, cap - pos));
        if (!dev.read_exact(start + pos, blk.data(), to_read)) break;

        size_t valid_len = 0;
        if (!is_plausible_text_block(blk.data(), to_read, &valid_len)) {
            break;
        }
        pos += valid_len;
        // If this block had trailing NULs (valid_len < to_read), it's the natural end of the file!
        if (valid_len < to_read) {
            exact = true;
            return pos;
        }
    }
    exact = (pos > 0);
    return pos;
}

// Generic streaming fallback for stream formats without a fixed header length (GZIP/XZ/ZSTD/FLAC/MP3/etc.):
// Scans forward block-by-block until hitting allocated live blocks, consecutive zero blocks,
// or the start of another known file magic signature.
uint64_t size_until_next_boundary(const BlockDevice& dev,
                                  uint64_t start,
                                  uint64_t max_len,
                                  uint32_t block_size,
                                  const std::vector<uint8_t>& alloc_bmp,
                                  bool skip_alloc,
                                  const std::unordered_set<uint64_t>& known_offsets) {
    constexpr size_t kChunkBlocks = 256; // 1 MiB at 4K blocks
    size_t chunk_bytes = kChunkBlocks * block_size;
    std::vector<uint8_t> buf(chunk_bytes);

    uint64_t pos = block_size; // Skip first block (which contains our own header)
    int zero_run = 0;

    while (pos < max_len) {
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(chunk_bytes, max_len - pos));
        size_t got = dev.read_at(start + pos, buf.data(), to_read);
        if (got < block_size) {
            pos += got;
            break;
        }

        for (size_t off = 0; off + block_size <= got; off += block_size) {
            uint64_t cur_off = start + pos + off;
            uint64_t abs_blk = cur_off / block_size;

            if (skip_alloc && is_block_alloc(alloc_bmp, abs_blk)) {
                return pos + off;
            }
            if (known_offsets.count(cur_off)) {
                return pos + off;
            }

            const uint8_t* p = buf.data() + off;
            if (is_all_zero(p, block_size)) {
                ++zero_run;
                if (zero_run >= 2) {
                    return pos + off - static_cast<uint64_t>(zero_run - 1) * block_size;
                }
                continue;
            }
            zero_run = 0;

            // Stop if another strong binary file header starts on this block boundary
            auto cls = classify_file_content(p, std::min<size_t>(block_size, 512));
            if (cls.confident && !cls.is_text) {
                return pos + off;
            }
        }
        pos += got;
    }

    return pos;
}

// ---------- Internal Metadata Filename Extraction for Raw Carved Files ----------

std::string to_lower_copy(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

std::string sanitize_carved_stem(std::string_view raw, std::string_view expected_ext) {
    // Strip leading/trailing whitespace, quotes, dots, slashes
    while (!raw.empty() && (static_cast<unsigned char>(raw.front()) <= 0x20 ||
                            raw.front() == '"' || raw.front() == '\'' || raw.front() == '/')) {
        raw.remove_prefix(1);
    }
    while (!raw.empty() && (static_cast<unsigned char>(raw.back()) <= 0x20 ||
                            raw.back() == '"' || raw.back() == '\'' || raw.back() == '.' || raw.back() == '/')) {
        raw.remove_suffix(1);
    }
    if (raw.empty()) return {};

    std::string out;
    out.reserve(std::min<size_t>(raw.size(), 64));
    bool prev_sep = false;
    bool has_alnum = false;

    for (char ch : raw) {
        unsigned char uc = static_cast<unsigned char>(ch);
        if (uc < 0x20 || uc == 0x7F) continue;
        char mapped = ch;
        if (ch == '/' || ch == '\\' || ch == ':' || ch == '*' || ch == '?' ||
            ch == '"' || ch == '<' || ch == '>' || ch == '|') {
            mapped = '_';
        }
        if (mapped == ' ' || mapped == '_') {
            if (out.empty() || prev_sep) continue;
            prev_sep = true;
            out.push_back(mapped == ' ' ? '_' : mapped);
        } else {
            prev_sep = false;
            if (std::isalnum(uc) || uc >= 0x80) has_alnum = true;
            out.push_back(mapped);
        }
        if (out.size() >= 64) break;
    }

    while (!out.empty() && (out.back() == '_' || out.back() == '.' || out.back() == '-')) {
        out.pop_back();
    }
    if (!has_alnum || out.size() < 2) return {};

    // Avoid duplicate trailing extension (e.g. "report.pdf" + ".pdf" -> "report")
    if (!expected_ext.empty() && out.size() > expected_ext.size()) {
        std::string tail = to_lower_copy(std::string_view(out).substr(out.size() - expected_ext.size()));
        if (tail == to_lower_copy(expected_ext)) {
            out.erase(out.size() - expected_ext.size());
            while (!out.empty() && (out.back() == '_' || out.back() == '.')) out.pop_back();
        }
    }

    // Reject uninformative generic placeholder titles
    std::string low = to_lower_copy(out);
    if (low == "untitled" || low == "document" || low == "default" || low == "index" ||
        low == "microsoft_word" || low == "slide_1" || low == "unknown" || low == "none") {
        return {};
    }
    return out;
}

std::string extract_gzip_name(const uint8_t* data, size_t len) {
    if (len < 12 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 0x08) return {};
    uint8_t flg = data[3];
    if ((flg & 0x08) == 0) return {}; // FNAME bit not set
    size_t pos = 10;
    if (flg & 0x04) { // FEXTRA
        if (pos + 2 > len) return {};
        uint16_t xlen = read_le16(data + pos);
        pos += 2 + xlen;
    }
    if (pos >= len) return {};
    size_t end = pos;
    while (end < len && end - pos < 128 && data[end] != 0) ++end;
    if (end == pos || end >= len) return {};
    std::string_view full(reinterpret_cast<const char*>(data + pos), end - pos);
    size_t slash = full.find_last_of("/\\");
    if (slash != std::string_view::npos) full.remove_prefix(slash + 1);
    return std::string(full);
}

std::string extract_tar_name(const uint8_t* data, size_t len) {
    if (len < 265 || std::memcmp(data + 257, "ustar", 5) != 0) return {};
    size_t n = 0;
    while (n < 100 && data[n] != 0) ++n;
    if (n == 0) return {};
    std::string_view path(reinterpret_cast<const char*>(data), n);
    while (path.rfind("./", 0) == 0) path.remove_prefix(2);
    while (!path.empty() && path.front() == '/') path.remove_prefix(1);
    size_t slash = path.find('/');
    std::string_view top = (slash != std::string_view::npos) ? path.substr(0, slash) : path;
    if (top.empty() || top == "." || top == "..") return {};
    return std::string(top);
}

std::string extract_zip_name(const uint8_t* data, size_t len) {
    if (len < 34 || std::memcmp(data, "PK\x03\x04", 4) != 0) return {};
    uint16_t nlen = read_le16(data + 26);
    if (nlen == 0 || nlen > 256 || 30u + nlen > len) return {};
    std::string_view entry(reinterpret_cast<const char*>(data + 30), nlen);
    while (!entry.empty() && entry.front() == '/') entry.remove_prefix(1);
    size_t slash = entry.find('/');
    std::string_view top = (slash != std::string_view::npos) ? entry.substr(0, slash) : entry;
    std::string low = to_lower_copy(top);
    // Skip internal boilerplate entries of OOXML / ODF / JAR / APK / EPUB containers
    if (low == "[content_types].xml" || low == "_rels" || low == "docprops" ||
        low == "word" || low == "xl" || low == "ppt" || low == "meta-inf" ||
        low == "mimetype" || low == "androidmanifest.xml" || low == "classes.dex" ||
        low == "res" || low == "__macosx") {
        return {};
    }
    return std::string(top);
}

std::string extract_jpeg_exif_name(const uint8_t* data, size_t len) {
    if (len < 32 || data[0] != 0xFF || data[1] != 0xD8) return {};
    size_t pos = 2;
    while (pos + 4 <= len && pos < 16384) {
        if (data[pos] != 0xFF) break;
        while (pos < len && data[pos] == 0xFF) ++pos;
        if (pos >= len) break;
        uint8_t marker = data[pos++];
        if (marker == 0xDA || marker == 0xD9) break; // SOS / EOI
        if (pos + 2 > len) break;
        uint16_t seg_len = read_be16(data + pos);
        if (seg_len < 2 || pos + seg_len > len) break;

        if (marker == 0xE1 && seg_len > 16 && std::memcmp(data + pos + 2, "Exif\0\0", 6) == 0) {
            const uint8_t* tiff = data + pos + 8;
            size_t tiff_len = seg_len - 8;
            if (tiff_len < 8) break;

            bool le = (tiff[0] == 'I' && tiff[1] == 'I');
            bool be = (tiff[0] == 'M' && tiff[1] == 'M');
            if (!le && !be) break;

            auto r16 = [&](const uint8_t* q) -> uint16_t { return le ? read_le16(q) : read_be16(q); };
            auto r32 = [&](const uint8_t* q) -> uint32_t { return le ? read_le32(q) : read_be32(q); };
            if (r16(tiff + 2) != 42) break;

            auto read_ascii_tag = [&](const uint8_t* ent) -> std::string {
                uint16_t type = r16(ent + 2);
                uint32_t cnt = r32(ent + 4);
                if (type != 2 || cnt == 0 || cnt > 64) return {};
                const uint8_t* src = nullptr;
                if (cnt <= 4) {
                    src = ent + 8;
                } else {
                    uint32_t voff = r32(ent + 8);
                    if (voff + cnt > tiff_len) return {};
                    src = tiff + voff;
                }
                size_t n = 0;
                while (n < cnt && src[n] != 0) ++n;
                return std::string(reinterpret_cast<const char*>(src), n);
            };

            std::string dt_orig, dt_main, model;
            uint32_t ifd0_off = r32(tiff + 4);
            uint32_t exif_ifd_off = 0;

            if (ifd0_off + 2 <= tiff_len) {
                uint16_t n_ent = r16(tiff + ifd0_off);
                for (uint16_t i = 0; i < n_ent && i < 64; ++i) {
                    size_t eo = ifd0_off + 2 + static_cast<size_t>(i) * 12;
                    if (eo + 12 > tiff_len) break;
                    uint16_t tag = r16(tiff + eo);
                    if (tag == 0x0110) model = read_ascii_tag(tiff + eo);
                    else if (tag == 0x0132) dt_main = read_ascii_tag(tiff + eo);
                    else if (tag == 0x8769) exif_ifd_off = r32(tiff + eo + 8);
                }
            }
            if (exif_ifd_off > 0 && exif_ifd_off + 2 <= tiff_len) {
                uint16_t n_ent = r16(tiff + exif_ifd_off);
                for (uint16_t i = 0; i < n_ent && i < 128; ++i) {
                    size_t eo = exif_ifd_off + 2 + static_cast<size_t>(i) * 12;
                    if (eo + 12 > tiff_len) break;
                    uint16_t tag = r16(tiff + eo);
                    if (tag == 0x9003) {
                        dt_orig = read_ascii_tag(tiff + eo);
                        break;
                    }
                }
            }

            std::string dt = !dt_orig.empty() ? dt_orig : dt_main;
            // Format "YYYY:MM:DD HH:MM:SS" -> "YYYY-MM-DD_HH-MM-SS"
            if (dt.size() >= 19 && dt[4] == ':' && dt[7] == ':' && dt[10] == ' ' && dt[13] == ':') {
                dt[4] = '-'; dt[7] = '-'; dt[10] = '_'; dt[13] = '-'; dt[16] = '-';
                dt = dt.substr(0, 19);
            } else {
                dt.clear();
            }

            if (!dt.empty() && !model.empty()) return "IMG_" + dt + "_" + model;
            if (!dt.empty()) return "IMG_" + dt;
            if (!model.empty()) return "IMG_" + model;
            break;
        }
        pos += seg_len;
    }
    return {};
}

std::string extract_png_title(const uint8_t* data, size_t len) {
    if (len < 33 || std::memcmp(data, "\x89PNG\r\n\x1A\n", 8) != 0) return {};
    size_t pos = 8;
    int chunks = 0;
    while (pos + 12 <= len && chunks < 32) {
        uint32_t clen = read_be32(data + pos);
        const char* ctype = reinterpret_cast<const char*>(data + pos + 4);
        if (std::memcmp(ctype, "IDAT", 4) == 0 || std::memcmp(ctype, "IEND", 4) == 0) break;
        if (clen <= 512 && pos + 12 + clen <= len && std::memcmp(ctype, "tEXt", 4) == 0) {
            const uint8_t* payload = data + pos + 8;
            if (clen > 6 && std::memcmp(payload, "Title\0", 6) == 0) {
                return std::string(reinterpret_cast<const char*>(payload + 6), clen - 6);
            }
        }
        if (clen > len - pos - 12) break;
        pos += 12 + clen;
        ++chunks;
    }
    return {};
}

std::string scan_pdf_title_in_buf(std::string_view sv) {
    // 1. Classic PDF Info dictionary: /Title (Some Title)
    size_t p = sv.find("/Title");
    while (p != std::string_view::npos && p + 8 < sv.size()) {
        size_t i = p + 6;
        while (i < sv.size() && (sv[i] == ' ' || sv[i] == '\t' || sv[i] == '\r' || sv[i] == '\n')) ++i;
        if (i < sv.size() && sv[i] == '(') {
            ++i;
            std::string title;
            int depth = 1;
            while (i < sv.size() && depth > 0 && title.size() < 96) {
                char c = sv[i++];
                if (c == '\\' && i < sv.size()) {
                    char esc = sv[i++];
                    if (esc == '(' || esc == ')' || esc == '\\') title.push_back(esc);
                    else if (esc == 'n' || esc == 'r' || esc == 't') title.push_back(' ');
                } else if (c == '(') {
                    ++depth;
                    title.push_back(c);
                } else if (c == ')') {
                    --depth;
                    if (depth > 0) title.push_back(c);
                } else {
                    title.push_back(c);
                }
            }
            // Skip UTF-16BE BOM encoded PDF strings unless pure ASCII/UTF-8
            if (!title.empty() && static_cast<unsigned char>(title[0]) != 0xFE) {
                return title;
            }
        }
        p = sv.find("/Title", p + 6);
    }

    // 2. XMP metadata: <dc:title>...<rdf:li ...>Title</rdf:li>
    size_t xp = sv.find("<dc:title");
    if (xp != std::string_view::npos) {
        size_t xend = sv.find("</dc:title>", xp);
        if (xend != std::string_view::npos && xend - xp < 1024) {
            std::string_view block = sv.substr(xp, xend - xp);
            size_t li = block.find("<rdf:li");
            if (li != std::string_view::npos) {
                size_t gt = block.find('>', li);
                size_t cl = (gt != std::string_view::npos) ? block.find("</rdf:li>", gt + 1) : std::string_view::npos;
                if (cl != std::string_view::npos && cl > gt + 1 && cl - (gt + 1) <= 128) {
                    return std::string(block.substr(gt + 1, cl - (gt + 1)));
                }
            }
        }
    }
    return {};
}

std::string extract_pdf_title(const BlockDevice& dev, uint64_t start, uint64_t fsize,
                              const uint8_t* head, size_t head_len) {
    std::string t = scan_pdf_title_in_buf(std::string_view(reinterpret_cast<const char*>(head), head_len));
    if (!t.empty()) return t;

    // PDF /Info dictionary is frequently located near the end of the file before %%EOF
    if (fsize > head_len && fsize <= 256ULL * 1024 * 1024) {
        constexpr size_t kTail = 16384;
        size_t want = static_cast<size_t>(std::min<uint64_t>(kTail, fsize));
        uint64_t off = start + fsize - want;
        std::vector<uint8_t> tail(want);
        size_t got = dev.read_at(off, tail.data(), want);
        if (got > 0) {
            return scan_pdf_title_in_buf(std::string_view(reinterpret_cast<const char*>(tail.data()), got));
        }
    }
    return {};
}

std::string decode_id3_text(const uint8_t* p, size_t len) {
    if (len < 2) return {};
    uint8_t enc = p[0];
    const uint8_t* s = p + 1;
    size_t slen = len - 1;

    if (enc == 0 || enc == 3) { // ISO-8859-1 or UTF-8
        size_t n = 0;
        while (n < slen && s[n] != 0) ++n;
        return std::string(reinterpret_cast<const char*>(s), n);
    }
    if (enc == 1 || enc == 2) { // UTF-16 (with or without BOM)
        bool le = (enc == 1);
        size_t off = 0;
        if (slen >= 2 && s[0] == 0xFF && s[1] == 0xFE) { le = true; off = 2; }
        else if (slen >= 2 && s[0] == 0xFE && s[1] == 0xFF) { le = false; off = 2; }
        std::string out;
        for (size_t i = off; i + 1 < slen; i += 2) {
            uint16_t ch = le ? read_le16(s + i) : read_be16(s + i);
            if (ch == 0) break;
            if (ch < 0x80) out.push_back(static_cast<char>(ch));
            else if (ch < 0x800) {
                out.push_back(static_cast<char>(0xC0 | (ch >> 6)));
                out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
            } else {
                out.push_back(static_cast<char>(0xE0 | (ch >> 12)));
                out.push_back(static_cast<char>(0x80 | ((ch >> 6) & 0x3F)));
                out.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
            }
        }
        return out;
    }
    return {};
}

std::string extract_mp3_id3_title(const uint8_t* data, size_t len) {
    if (len < 20 || std::memcmp(data, "ID3", 3) != 0) return {};
    uint8_t ver = data[3];
    if (ver != 3 && ver != 4) return {};
    uint32_t tag_sz = ((static_cast<uint32_t>(data[6] & 0x7F)) << 21) |
                      ((static_cast<uint32_t>(data[7] & 0x7F)) << 14) |
                      ((static_cast<uint32_t>(data[8] & 0x7F)) << 7) |
                      (static_cast<uint32_t>(data[9] & 0x7F));
    size_t limit = std::min<size_t>(len, 10ULL + tag_sz);
    size_t pos = 10;
    std::string title, artist;
    int frames = 0;

    while (pos + 10 <= limit && frames < 64) {
        if (data[pos] == 0) break;
        uint32_t fsz = (ver == 4)
            ? (((static_cast<uint32_t>(data[pos + 4] & 0x7F)) << 21) |
               ((static_cast<uint32_t>(data[pos + 5] & 0x7F)) << 14) |
               ((static_cast<uint32_t>(data[pos + 6] & 0x7F)) << 7) |
               (static_cast<uint32_t>(data[pos + 7] & 0x7F)))
            : read_be32(data + pos + 4);
        if (fsz == 0 || pos + 10 + fsz > limit) break;

        if (std::memcmp(data + pos, "TIT2", 4) == 0 && fsz <= 256) {
            title = decode_id3_text(data + pos + 10, fsz);
        } else if (std::memcmp(data + pos, "TPE1", 4) == 0 && fsz <= 256) {
            artist = decode_id3_text(data + pos + 10, fsz);
        }
        if (!title.empty() && !artist.empty()) break;
        pos += 10 + fsz;
        ++frames;
    }

    if (!artist.empty() && !title.empty()) return artist + " - " + title;
    return !title.empty() ? title : artist;
}

std::string extract_pe_original_filename(const BlockDevice& dev, uint64_t start, uint64_t fsize,
                                         const uint8_t* head, size_t head_len) {
    if (head_len < 128 || head[0] != 'M' || head[1] != 'Z') return {};
    uint32_t pe_off = read_le32(head + 0x3C);
    if (pe_off > 4096 || pe_off + 24 > head_len) return {};
    if (std::memcmp(head + pe_off, "PE\0\0", 4) != 0) return {};

    uint16_t num_sec = read_le16(head + pe_off + 6);
    uint16_t opt_sz = read_le16(head + pe_off + 20);
    size_t sec_off = pe_off + 24 + opt_sz;
    if (num_sec == 0 || num_sec > 64 || sec_off + static_cast<size_t>(num_sec) * 40 > head_len) {
        return {};
    }

    // Locate .rsrc section for VS_VERSION_INFO OriginalFilename
    uint32_t rsrc_raw_off = 0, rsrc_raw_sz = 0;
    for (uint16_t i = 0; i < num_sec; ++i) {
        const uint8_t* s = head + sec_off + static_cast<size_t>(i) * 40;
        if (std::memcmp(s, ".rsrc\0\0\0", 8) == 0) {
            rsrc_raw_sz = read_le32(s + 16);
            rsrc_raw_off = read_le32(s + 20);
            break;
        }
    }
    if (rsrc_raw_off == 0 || rsrc_raw_sz < 64 || rsrc_raw_off >= fsize) return {};

    size_t to_scan = static_cast<size_t>(std::min<uint64_t>({rsrc_raw_sz, 256ULL * 1024, fsize - rsrc_raw_off}));
    std::vector<uint8_t> rsrc(to_scan);
    size_t got = dev.read_at(start + rsrc_raw_off, rsrc.data(), to_scan);
    if (got < 64) return {};

    // UTF-16LE key "OriginalFilename\0"
    static constexpr uint8_t kKey[] = {
        'O',0,'r',0,'i',0,'g',0,'i',0,'n',0,'a',0,'l',0,
        'F',0,'i',0,'l',0,'e',0,'n',0,'a',0,'m',0,'e',0, 0,0
    };
    auto it = std::search(rsrc.begin(), rsrc.begin() + static_cast<std::ptrdiff_t>(got),
                          std::begin(kKey), std::end(kKey));
    if (it == rsrc.begin() + static_cast<std::ptrdiff_t>(got)) return {};

    size_t pos = static_cast<size_t>(it - rsrc.begin()) + sizeof(kKey);
    // Align to 4-byte boundary (StringFileInfo value alignment), skip padding zeros
    while (pos + 2 <= got && pos < static_cast<size_t>(it - rsrc.begin()) + sizeof(kKey) + 6 &&
           rsrc[pos] == 0 && rsrc[pos + 1] == 0) {
        pos += 2;
    }

    std::string out;
    for (size_t i = pos; i + 1 < got && out.size() < 96; i += 2) {
        uint16_t ch = read_le16(rsrc.data() + i);
        if (ch == 0) break;
        if (ch >= 0x20 && ch < 0x7F) out.push_back(static_cast<char>(ch));
        else return {};
    }
    return out;
}

std::string extract_text_or_html_title(const uint8_t* data, size_t len, std::string_view ext) {
    size_t lim = std::min<size_t>(len, 4096);
    std::string_view sv(reinterpret_cast<const char*>(data), lim);

    if (ext == ".html" || ext == ".htm" || ext == ".xml") {
        std::string low = to_lower_copy(sv);
        size_t s = low.find("<title>");
        if (s != std::string::npos) {
            size_t e = low.find("</title>", s + 7);
            if (e != std::string::npos && e > s + 7 && e - (s + 7) <= 128) {
                return std::string(sv.substr(s + 7, e - (s + 7)));
            }
        }
    }

    // Markdown or plain text heading (skip shebangs like #!/bin/bash)
    if (sv.size() >= 4 && sv[0] == '#' && sv[1] == ' ') {
        size_t eol = sv.find_first_of("\r\n");
        std::string_view line = (eol != std::string_view::npos) ? sv.substr(2, eol - 2) : sv.substr(2);
        if (line.size() >= 3 && line.size() <= 80) {
            return std::string(line);
        }
    }
    return {};
}

std::string extract_carved_metadata_stem(const BlockDevice& dev,
                                         uint64_t start,
                                         uint64_t fsize,
                                         const uint8_t* head,
                                         size_t head_len,
                                         const ContentClassification& cls) {
    // Load up to 16 KiB header from cached_dev (usually 0 syscalls because it's inside the 4 MiB scan chunk!)
    std::vector<uint8_t> hdr_buf;
    const uint8_t* data = head;
    size_t len = head_len;
    size_t want_hdr = static_cast<size_t>(std::min<uint64_t>(16384, fsize));
    if (want_hdr > head_len && (cls.extension == ".jpg" || cls.extension == ".pdf" ||
                                cls.extension == ".mp3" || cls.extension == ".png" ||
                                cls.extension == ".html" || cls.extension == ".exe")) {
        hdr_buf.resize(want_hdr);
        size_t got = dev.read_at(start, hdr_buf.data(), want_hdr);
        if (got >= head_len) {
            data = hdr_buf.data();
            len = got;
        }
    }

    std::string raw;
    if (cls.extension == ".gz") {
        raw = extract_gzip_name(data, len);
    } else if (cls.extension == ".tar") {
        raw = extract_tar_name(data, len);
    } else if (cls.extension == ".zip") {
        raw = extract_zip_name(data, len);
    } else if (cls.extension == ".jpg" || cls.extension == ".jpeg") {
        raw = extract_jpeg_exif_name(data, len);
    } else if (cls.extension == ".png") {
        raw = extract_png_title(data, len);
    } else if (cls.extension == ".pdf") {
        raw = extract_pdf_title(dev, start, fsize, data, len);
    } else if (cls.extension == ".mp3") {
        raw = extract_mp3_id3_title(data, len);
    } else if (cls.extension == ".exe" || cls.extension == ".dll") {
        raw = extract_pe_original_filename(dev, start, fsize, data, len);
    } else if (cls.is_text || cls.extension == ".html" || cls.extension == ".xml") {
        raw = extract_text_or_html_title(data, len, cls.extension);
    }

    return sanitize_carved_stem(raw, cls.extension);
}

const char* clean_fallback_prefix(FileCategory cat, std::string_view ext) {
    switch (cat) {
        case FileCategory::Images:         return "Image";
        case FileCategory::Videos:         return "Video";
        case FileCategory::Audio:          return "Audio";
        case FileCategory::Archives:       return "Archive";
        case FileCategory::Documents:      return "Document";
        case FileCategory::Databases:      return "Database";
        case FileCategory::Executables:    return "Executable";
        case FileCategory::DiskImages:     return "DiscImage";
        case FileCategory::ScriptsAndText:
            return (ext == ".sh" || ext == ".py" || ext == ".pl" || ext == ".rb") ? "Script" : "Text";
        case FileCategory::Other:          return "File";
    }
    return "File";
}

std::string deduplicate_carved_name(const std::string& base_stem,
                                    const std::string& ext,
                                    FileCategory cat,
                                    std::unordered_map<std::string, uint32_t>& used_names) {
    std::string key = std::to_string(static_cast<int>(cat)) + "|" + to_lower_copy(base_stem + ext);
    uint32_t& cnt = used_names[key];
    ++cnt;
    if (cnt == 1) {
        return base_stem + ext;
    }
    return base_stem + "_" + std::to_string(cnt) + ext;
}

} // namespace

uint64_t RawCarver::calculate_exact_size(const BlockDevice& dev,
                                         uint64_t start_offset,
                                         uint64_t max_available,
                                         const uint8_t* head,
                                         size_t head_len,
                                         bool& exact_out) {
    exact_out = false;
    if (!head || head_len < 8) return 0;

    if (head_len >= 12 && std::memcmp(head + 4, "ftyp", 4) == 0) {
        return size_iso_bmff(dev, start_offset, max_available, exact_out);
    }
    if (head[0] == 0x1A && head[1] == 0x45 && head[2] == 0xDF && head[3] == 0xA3) {
        return size_ebml(dev, start_offset, max_available, exact_out);
    }
    if (head_len >= 32 && std::memcmp(head, "\x37\x7A\xBC\xAF\x27\x1C", 6) == 0) {
        return size_7z(head, head_len, max_available, exact_out);
    }
    if (head_len >= 32 && std::memcmp(head, "SQLite format 3\0", 16) == 0) {
        return size_sqlite(head, head_len, max_available, exact_out);
    }
    if (head_len >= 12 && std::memcmp(head, "RIFF", 4) == 0) {
        return size_riff(dev, start_offset, max_available, exact_out);
    }
    if (head_len >= 8 && std::memcmp(head, "\x89PNG\r\n\x1A\n", 8) == 0) {
        return size_png(dev, start_offset, max_available, exact_out);
    }
    if (head_len >= 26 && head[0] == 'B' && head[1] == 'M') {
        return size_bmp(head, head_len, max_available, exact_out);
    }
    if (head_len >= 265 && std::memcmp(head + 257, "ustar", 5) == 0) {
        return size_tar(dev, start_offset, max_available, exact_out);
    }
    if (head_len >= 64 && std::memcmp(head, "\x7F" "ELF", 4) == 0) {
        return size_elf(dev, start_offset, max_available, head, head_len, exact_out);
    }
    if (head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF) {
        return size_jpeg(dev, start_offset, max_available, exact_out);
    }
    if (head_len >= 5 && std::memcmp(head, "%PDF-", 5) == 0) {
        return size_pdf(dev, start_offset, max_available, exact_out);
    }
    if (head_len >= 30 && std::memcmp(head, "PK\x03\x04", 4) == 0) {
        return size_zip(dev, start_offset, max_available, exact_out);
    }
    if (head_len >= 5 && std::memcmp(head, "OggS\x00", 5) == 0) {
        return size_ogg(dev, start_offset, max_available, exact_out);
    }
    if (head_len >= 6 && (std::memcmp(head, "GIF87a", 6) == 0 || std::memcmp(head, "GIF89a", 6) == 0)) {
        return size_gif(dev, start_offset, max_available, exact_out);
    }
    if (head_len >= 72 && std::memcmp(head, "QFI\xFB", 4) == 0) {
        return size_qcow2(head, head_len, max_available, exact_out);
    }
    return 0;
}

std::vector<RecoveredFile> RawCarver::scan(const BlockDevice& dev,
                                           uint32_t step_size,
                                           const std::vector<uint8_t>& allocated_bitmap,
                                           const std::unordered_set<uint64_t>& known_offsets,
                                           const ScanOptions& options,
                                           uint64_t start_file_id,
                                           const ProgressCallback& progress_cb,
                                           const FileDiscoveredCallback& file_cb,
                                           const std::atomic<bool>& cancel_flag,
                                           std::vector<OrphanExtentBlock>* orphan_extents_out) {
    std::vector<RecoveredFile> carved;
    if (step_size < 512) step_size = 4096;

    const uint64_t total_bytes = dev.size();
    const bool skip_alloc = (!options.raw_carve_allocated_blocks && !allocated_bitmap.empty());

    // Stream in 4 MiB chunks with OS sequential read-ahead, periodic page-cache eviction,
    // double-buffered background prefetch, and zero-syscall in-buffer container size parsing.
    const size_t chunk_size = std::max<size_t>(4 * 1024 * 1024, step_size);
    std::vector<uint8_t> buffer(chunk_size);
    dev.advise_sequential();

    // Fast byte-granular skip over completely allocated 4 MiB regions without issuing disk I/O
    auto find_next_unalloc_offset = [&](uint64_t off) -> uint64_t {
        if (!skip_alloc) return off;
        while (off < total_bytes) {
            uint64_t blk_start = off / step_size;
            uint64_t blk_count = std::min<uint64_t>(chunk_size / step_size,
                                                    (total_bytes - off) / step_size);
            if (blk_count == 0) break;
            bool any_free = false;
            uint64_t i = 0;
            while (i < blk_count && ((blk_start + i) & 7ULL) != 0) {
                if (!is_block_alloc(allocated_bitmap, blk_start + i)) {
                    any_free = true;
                    break;
                }
                ++i;
            }
            if (!any_free) {
                while (i + 8 <= blk_count) {
                    uint64_t byte_idx = (blk_start + i) >> 3;
                    if (byte_idx >= allocated_bitmap.size() || allocated_bitmap[byte_idx] != 0xFF) {
                        any_free = true;
                        break;
                    }
                    i += 8;
                }
            }
            if (!any_free) {
                while (i < blk_count) {
                    if (!is_block_alloc(allocated_bitmap, blk_start + i)) {
                        any_free = true;
                        break;
                    }
                    ++i;
                }
            }
            if (any_free) break;
            off += blk_count * step_size;
        }
        return off;
    };

    const bool use_async_prefetch = (total_bytes > chunk_size);
    ChunkPrefetcher prefetcher(dev, chunk_size, options.read_tolerance, cancel_flag, use_async_prefetch);
    CachedWindowBlockDevice cached_dev(dev);

    uint64_t offset = 0;
    uint64_t next_id = start_file_id;
    uint64_t carve_counter = 1;
    std::unordered_map<std::string, uint32_t> used_names;
    uint64_t last_reported = 0;
    uint64_t evicted_up_to = 0;
    uint64_t last_carved_end = 0;
    ReadErrorStats err_stats;

    while (offset < total_bytes) {
        if (cancel_flag.load(std::memory_order_relaxed)) break;

        if (progress_cb && (offset - last_reported >= 8ULL * 1024 * 1024 || offset == 0)) {
            last_reported = offset;
            ScanProgress p;
            p.phase = "Raw file recognition (scanning unallocated space)...";
            p.fraction = static_cast<double>(offset) / std::max<uint64_t>(1, total_bytes);
            p.bytes_scanned = offset;
            p.total_bytes = total_bytes;
            p.files_found = carved.size();
            p.bad_regions_skipped = err_stats.bad_regions;
            p.unreadable_bytes = err_stats.unreadable_bytes;
            progress_cb(p);
        }

        // Fast skip whole allocated chunks without issuing disk I/O
        uint64_t next_unalloc = find_next_unalloc_offset(offset);
        if (next_unalloc != offset) {
            offset = next_unalloc;
            if (offset >= total_bytes) break;
        }

        size_t to_read = static_cast<size_t>(std::min<uint64_t>(chunk_size, total_bytes - offset));
        size_t got = prefetcher.read_chunk(offset, to_read, buffer, err_stats);
        if (got == 0) {
            if (cancel_flag.load(std::memory_order_relaxed)) break;
            // Skip past unreadable block instead of aborting the scan!
            uint64_t skip = std::max<uint64_t>(step_size, options.read_tolerance.skip_size_bytes);
            offset += skip;
            continue;
        }

        // Kick off async prefetch for the next unallocated chunk while CPU scans `buffer`
        uint64_t next_prefetch_off = find_next_unalloc_offset(offset + got);
        if (next_prefetch_off < total_bytes) {
            size_t next_len = static_cast<size_t>(std::min<uint64_t>(chunk_size, total_bytes - next_prefetch_off));
            prefetcher.prefetch(next_prefetch_off, next_len);
        }

        cached_dev.set_chunk(offset, buffer.data(), got);

        size_t local = 0;
        while (local + 32 <= got) {
            if (cancel_flag.load(std::memory_order_relaxed)) break;

            uint64_t abs_off = offset + local;
            uint64_t abs_blk = abs_off / step_size;

            if (skip_alloc && is_block_alloc(allocated_bitmap, abs_blk)) {
                local += step_size;
                continue;
            }
            if (known_offsets.count(abs_off)) {
                local += step_size;
                continue;
            }

            const uint8_t* p = buffer.data() + local;
            size_t avail_in_blk = std::min<size_t>(step_size, got - local);

            // Fast zero-block skip (ZERO syscalls; ISO 9660 is detected directly when landing on CD001)
            if (is_all_zero(p, std::min<size_t>(avail_in_blk, 512))) {
                local += step_size;
                continue;
            }

            // Detect unallocated orphan ext4 extent leaf blocks (0xF30A, depth=0) for stitching
            // incomplete large deleted files (e.g. >42.5 GiB multi-leaf extent trees)!
            if (orphan_extents_out && avail_in_blk == step_size && step_size >= 1024 &&
                orphan_extents_out->size() < 65536 &&
                read_le16(p) == EXT4_EXTENT_MAGIC) {
                uint16_t eh_entries = read_le16(p + 2);
                uint16_t eh_max = read_le16(p + 4);
                uint16_t eh_depth = read_le16(p + 6);
                uint16_t expected_max = static_cast<uint16_t>((step_size - 12) / 12);
                if (eh_depth == 0 && eh_max == expected_max && eh_entries <= eh_max) {
                    uint64_t phys0 = (static_cast<uint64_t>(read_le16(p + 18)) << 32) | read_le32(p + 20);
                    uint64_t total_blks = total_bytes / step_size;
                    if (phys0 > 0 && phys0 < total_blks) {
                        OrphanExtentBlock ob;
                        ob.fs_block = abs_blk;
                        ob.first_logical = read_le32(p + 12);
                        ob.active_entries = eh_entries;
                        ob.data.assign(p, p + step_size);
                        orphan_extents_out->push_back(std::move(ob));
                    }
                }
            }

            // Detect ISO 9660 Primary Volume Descriptor (\x01CD001\x01 at iso_start + 0x8000) in-buffer!
            if (avail_in_blk >= 132 && p[0] == 0x01 && std::memcmp(p + 1, "CD001\x01", 6) == 0 &&
                abs_off >= 0x8000) {
                uint64_t iso_start = abs_off - 0x8000;
                uint64_t iso_max = total_bytes - iso_start;
                uint32_t vol_blocks = read_le32(p + 80);
                uint16_t blk_sz = read_le16(p + 128);
                if (blk_sz == 0) blk_sz = 2048;
                uint64_t iso_sz = static_cast<uint64_t>(vol_blocks) * static_cast<uint64_t>(blk_sz);

                if (iso_start >= last_carved_end &&
                    iso_sz >= 0x8800 && iso_sz <= iso_max &&
                    !known_offsets.count(iso_start) &&
                    !(skip_alloc && is_block_alloc(allocated_bitmap, iso_start / step_size))) {
                    uint8_t sys_area[512];
                    if (cached_dev.read_exact(iso_start, sys_area, sizeof(sys_area)) &&
                        is_all_zero(sys_area, sizeof(sys_area))) {
                        RecoveredFile rf;
                        rf.id = next_id++;
                        rf.size_bytes = iso_sz;
                        rf.primary_offset = iso_start;
                        rf.detected_type = "ISO 9660 Optical Disc Image";
                        rf.suggested_ext = ".iso";
                        rf.category = FileCategory::DiskImages;
                        rf.source = RecoverySource::RawCarved;
                        rf.is_deleted = true;
                        rf.has_data = true;
                        rf.runs.push_back({iso_start, iso_sz, false});

                        std::string vol_stem = sanitize_carved_stem(
                            std::string_view(reinterpret_cast<const char*>(p + 40), 32), ".iso");
                        if (!vol_stem.empty()) {
                            rf.name = deduplicate_carved_name(vol_stem, ".iso", rf.category, used_names);
                        } else {
                            char nb[64];
                            std::snprintf(nb, sizeof(nb), "DiscImage_%05llu",
                                          static_cast<unsigned long long>(carve_counter++));
                            rf.name = deduplicate_carved_name(nb, ".iso", rf.category, used_names);
                        }
                        rf.full_path = std::string("/[Raw Carved Files]/") +
                                       file_category_name(rf.category) + "/" + rf.name;
                        rf.mapped_bytes = iso_sz;
                        if (file_cb) file_cb(rf);
                        carved.push_back(std::move(rf));

                        last_carved_end = iso_start + iso_sz;
                        uint64_t next_off = iso_start + ((iso_sz + step_size - 1) / step_size) * step_size;
                        if (next_off > abs_off && next_off < offset + got) {
                            local = static_cast<size_t>(next_off - offset);
                            continue;
                        } else if (next_off >= offset + got) {
                            offset = next_off;
                            goto next_chunk;
                        }
                    }
                }
            }

            ContentClassification cls = classify_file_content(p, avail_in_blk);
            if (!cls.confident) {
                local += step_size;
                continue;
            }
            if (cls.is_text && !options.detect_text_without_ext) {
                local += step_size;
                continue;
            }

            uint64_t max_avail = total_bytes - abs_off;
            bool exact = false;
            uint64_t fsize = 0;

            if (cls.is_text) {
                fsize = size_text_stream(cached_dev, abs_off, max_avail, step_size,
                                         allocated_bitmap, skip_alloc, exact);
                if (fsize < 16) {
                    local += step_size;
                    continue;
                }
            } else {
                fsize = calculate_exact_size(cached_dev, abs_off, max_avail, p, avail_in_blk, exact);
                if (fsize == 0) {
                    fsize = size_until_next_boundary(cached_dev, abs_off, max_avail, step_size,
                                                     allocated_bitmap, skip_alloc, known_offsets);
                    exact = false;
                }
            }

            if (fsize == 0) {
                local += step_size;
                continue;
            }

            RecoveredFile rf;
            rf.id = next_id++;
            rf.size_bytes = fsize;
            rf.primary_offset = abs_off;
            rf.detected_type = cls.type_name;
            rf.suggested_ext = cls.extension;
            rf.category = cls.category;
            rf.source = RecoverySource::RawCarved;
            rf.is_deleted = true;
            rf.has_data = true;
            rf.size_estimated = !exact;
            rf.runs.push_back({abs_off, fsize, false});

            std::string meta_stem = extract_carved_metadata_stem(cached_dev, abs_off, fsize, p, avail_in_blk, cls);
            if (!meta_stem.empty()) {
                rf.name = deduplicate_carved_name(meta_stem, cls.extension, rf.category, used_names);
            } else {
                char nb[64];
                std::snprintf(nb, sizeof(nb), "%s_%05llu",
                              clean_fallback_prefix(rf.category, cls.extension),
                              static_cast<unsigned long long>(carve_counter++));
                rf.name = deduplicate_carved_name(nb, cls.extension, rf.category, used_names);
            }
            rf.full_path = std::string("/[Raw Carved Files]/") +
                           file_category_name(rf.category) + "/" + rf.name;
            rf.mapped_bytes = fsize;
            if (file_cb) file_cb(rf);
            carved.push_back(std::move(rf));

            last_carved_end = abs_off + fsize;

            // Advance past the entire carved file so we don't re-scan its interior!
            uint64_t advance = ((fsize + step_size - 1) / step_size) * step_size;
            if (advance < step_size) advance = step_size;

            if (local + advance < got) {
                local += static_cast<size_t>(advance);
            } else {
                offset = abs_off + advance;
                goto next_chunk;
            }
        }

        offset += got;
    next_chunk:
        // Periodically drop scanned pages from OS page cache (keeping a 64 KiB tail window)
        // so scanning a 500 GB+ drive never bloats RAM or makes the desktop sluggish.
        if (offset > 65536 && (offset - 65536) > evicted_up_to &&
            (offset - 65536 - evicted_up_to) >= 32ULL * 1024 * 1024) {
            uint64_t safe_end = offset - 65536;
            dev.advise_dontneed(evicted_up_to, safe_end - evicted_up_to);
            evicted_up_to = safe_end;
        }
    }

    if (progress_cb) {
        ScanProgress p;
        p.phase = "Raw file recognition complete.";
        p.fraction = 1.0;
        p.bytes_scanned = total_bytes;
        p.total_bytes = total_bytes;
        p.files_found = carved.size();
        progress_cb(p);
    }

    return carved;
}

} // namespace oer
