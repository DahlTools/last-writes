// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/file_signatures.hpp"
#include "core/endian_utils.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace oer {

namespace {

std::string lowercase_ext(const std::string& filename) {
    auto dot = filename.rfind('.');
    if (dot == std::string::npos || dot == 0 || dot + 1 >= filename.size()) return "";
    std::string ext = filename.substr(dot);
    for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return ext;
}

bool starts_with(const uint8_t* data, size_t len, const char* sig, size_t sig_len) {
    return len >= sig_len && std::memcmp(data, sig, sig_len) == 0;
}

bool contains_bytes(const uint8_t* data, size_t len, const char* needle) {
    size_t nlen = std::strlen(needle);
    if (nlen == 0 || len < nlen) return false;
    for (size_t i = 0; i + nlen <= len; ++i) {
        if (std::memcmp(data + i, needle, nlen) == 0) return true;
    }
    return false;
}

bool is_valid_iso_bmff_brand(const uint8_t* brand) {
    for (int i = 0; i < 4; ++i) {
        uint8_t c = brand[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == ' ' || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

} // namespace

bool is_plausible_text_block(const uint8_t* data, size_t len, size_t* valid_text_len_out) {
    if (!data || len < 8) return false;

    // Fast-fail on first byte before scanning trailing NULs (rejects ~90% of binary blocks in O(1))
    uint8_t b0 = data[0];
    if (b0 == 0 || (b0 < 0x20 && b0 != '\n' && b0 != '\r' && b0 != '\t') || b0 == 0x7F ||
        (b0 >= 0x80 && b0 < 0xC2) || b0 >= 0xF5) {
        return false;
    }

    // Trim trailing zero padding (common in the last block of a file on disk)
    size_t effective = len;
    while (effective > 0 && data[effective - 1] == 0) {
        --effective;
    }
    if (effective < 8) return false;

    // Verify no embedded NULs or invalid control/UTF-8 bytes (fail immediately on first bad byte)
    size_t printable = 0;
    size_t newlines_or_spaces = 0;

    size_t i = 0;
    while (i < effective) {
        uint8_t c = data[i];
        if (c == '\n' || c == '\r' || c == '\t' || c == ' ') {
            ++printable;
            ++newlines_or_spaces;
            ++i;
        } else if (c >= 0x20 && c <= 0x7E) {
            ++printable;
            ++i;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < effective && (data[i + 1] & 0xC0) == 0x80) {
            printable += 2;
            i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < effective &&
                   (data[i + 1] & 0xC0) == 0x80 && (data[i + 2] & 0xC0) == 0x80) {
            printable += 3;
            i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < effective &&
                   (data[i + 1] & 0xC0) == 0x80 && (data[i + 2] & 0xC0) == 0x80 &&
                   (data[i + 3] & 0xC0) == 0x80) {
            printable += 4;
            i += 4;
        } else {
            return false;
        }
    }

    double ratio = static_cast<double>(printable) / static_cast<double>(effective);
    if (ratio < 0.98) return false;

    // Require some whitespace or structured punctuation if buffer is long, to avoid false positives
    if (effective >= 64 && newlines_or_spaces == 0) {
        // Allow compact JSON/CSV/base64 only if structured
        if (data[0] != '{' && data[0] != '[' && data[0] != '<') return false;
    }

    if (valid_text_len_out) *valid_text_len_out = effective;
    return true;
}

ContentClassification classify_file_content(const uint8_t* data,
                                            size_t len,
                                            const std::string& filename_hint) {
    if (!data || len < 4) {
        return classify_by_filename_only(filename_hint);
    }

    // --- Images ---
    if (len >= 8 && std::memcmp(data, "\x89PNG\r\n\x1A\n", 8) == 0) {
        return {"PNG Image", ".png", FileCategory::Images, true, false};
    }
    if (len >= 4 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF &&
        (data[3] == 0xE0 || data[3] == 0xE1 || data[3] == 0xE2 || data[3] == 0xDB ||
         data[3] == 0xEE || data[3] == 0xFE || data[3] == 0xC0)) {
        return {"JPEG Image", ".jpg", FileCategory::Images, true, false};
    }
    if (starts_with(data, len, "GIF87a", 6) || starts_with(data, len, "GIF89a", 6)) {
        return {"GIF Image", ".gif", FileCategory::Images, true, false};
    }
    if (len >= 12 && std::memcmp(data, "RIFF", 4) == 0) {
        if (std::memcmp(data + 8, "WEBP", 4) == 0) {
            return {"WebP Image", ".webp", FileCategory::Images, true, false};
        }
        if (std::memcmp(data + 8, "AVI ", 4) == 0) {
            return {"AVI Video", ".avi", FileCategory::Videos, true, false};
        }
        if (std::memcmp(data + 8, "WAVE", 4) == 0) {
            return {"WAV Audio", ".wav", FileCategory::Audio, true, false};
        }
    }
    if (len >= 26 && data[0] == 'B' && data[1] == 'M') {
        uint32_t dib = read_le32(data + 14);
        if (dib == 12 || dib == 40 || dib == 52 || dib == 56 || dib == 108 || dib == 124) {
            return {"BMP Image", ".bmp", FileCategory::Images, true, false};
        }
    }
    if (starts_with(data, len, "8BPS\x00\x01", 6) || starts_with(data, len, "8BPS\x00\x02", 6)) {
        return {"Adobe Photoshop Document", ".psd", FileCategory::Images, true, false};
    }
    if (starts_with(data, len, "II*\x00", 4) || starts_with(data, len, "MM\x00*", 4)) {
        return {"TIFF Image", ".tif", FileCategory::Images, true, false};
    }

    // --- Videos & ISO BMFF (MP4 / MOV / M4V / M4A / HEIC / AVIF) ---
    if (len >= 12 && std::memcmp(data + 4, "ftyp", 4) == 0) {
        uint32_t box_sz = read_be32(data);
        if (box_sz >= 16 && box_sz <= 4096 && is_valid_iso_bmff_brand(data + 8)) {
            if (std::memcmp(data + 8, "qt  ", 4) == 0) {
                return {"QuickTime MOV Video", ".mov", FileCategory::Videos, true, false};
            }
            if (std::memcmp(data + 8, "M4A ", 4) == 0) {
                return {"M4A Audio", ".m4a", FileCategory::Audio, true, false};
            }
            if (std::memcmp(data + 8, "heic", 4) == 0 || std::memcmp(data + 8, "mif1", 4) == 0) {
                return {"HEIC Image", ".heic", FileCategory::Images, true, false};
            }
            if (std::memcmp(data + 8, "avif", 4) == 0) {
                return {"AVIF Image", ".avif", FileCategory::Images, true, false};
            }
            return {"MP4 Video", ".mp4", FileCategory::Videos, true, false};
        }
    }
    if (len >= 8 && data[0] == 0x1A && data[1] == 0x45 && data[2] == 0xDF && data[3] == 0xA3) {
        if (contains_bytes(data, std::min<size_t>(len, 128), "webm")) {
            return {"WebM Video", ".webm", FileCategory::Videos, true, false};
        }
        return {"Matroska MKV Video", ".mkv", FileCategory::Videos, true, false};
    }
    if (len >= 9 && std::memcmp(data, "FLV\x01", 4) == 0 && (data[4] & 0xFA) == 0) {
        return {"FLV Video", ".flv", FileCategory::Videos, true, false};
    }
    if (len >= 16 && std::memcmp(data, "\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C", 16) == 0) {
        return {"WMV/ASF Media", ".wmv", FileCategory::Videos, true, false};
    }

    // --- Audio ---
    if (starts_with(data, len, "fLaC", 4)) {
        return {"FLAC Lossless Audio", ".flac", FileCategory::Audio, true, false};
    }
    if (starts_with(data, len, "OggS\x00", 5)) {
        if (contains_bytes(data, std::min<size_t>(len, 64), "theora")) {
            return {"OGV Video", ".ogv", FileCategory::Videos, true, false};
        }
        return {"OGG Audio", ".ogg", FileCategory::Audio, true, false};
    }
    if (len >= 10 && std::memcmp(data, "ID3", 3) == 0 && data[3] <= 4 && data[4] == 0) {
        return {"MP3 Audio", ".mp3", FileCategory::Audio, true, false};
    }
    if (starts_with(data, len, "MThd\x00\x00\x00\x06", 8)) {
        return {"MIDI Audio", ".mid", FileCategory::Audio, true, false};
    }

    // --- Documents ---
    if (starts_with(data, len, "%PDF-", 5)) {
        return {"PDF Document", ".pdf", FileCategory::Documents, true, false};
    }
    if (starts_with(data, len, "{\\rtf", 5)) {
        return {"RTF Document", ".rtf", FileCategory::Documents, true, true};
    }
    if (len >= 8 && std::memcmp(data, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8) == 0) {
        return {"Microsoft Office Document (OLE2)", ".doc", FileCategory::Documents, true, false};
    }

    // --- Archives & Office OpenXML / ODF (ZIP-based) ---
    if (len >= 30 && std::memcmp(data, "PK\x03\x04", 4) == 0) {
        if (contains_bytes(data, std::min<size_t>(len, 512), "word/")) {
            return {"Word Document (DOCX)", ".docx", FileCategory::Documents, true, false};
        }
        if (contains_bytes(data, std::min<size_t>(len, 512), "xl/")) {
            return {"Excel Spreadsheet (XLSX)", ".xlsx", FileCategory::Documents, true, false};
        }
        if (contains_bytes(data, std::min<size_t>(len, 512), "ppt/")) {
            return {"PowerPoint Presentation (PPTX)", ".pptx", FileCategory::Documents, true, false};
        }
        if (contains_bytes(data, std::min<size_t>(len, 256), "application/vnd.oasis.opendocument")) {
            return {"OpenDocument File", ".odt", FileCategory::Documents, true, false};
        }
        if (contains_bytes(data, std::min<size_t>(len, 256), "application/epub+zip")) {
            return {"EPUB E-Book", ".epub", FileCategory::Documents, true, false};
        }
        return {"ZIP Archive", ".zip", FileCategory::Archives, true, false};
    }
    if (len >= 32 && std::memcmp(data, "\x37\x7A\xBC\xAF\x27\x1C", 6) == 0) {
        return {"7-Zip Archive", ".7z", FileCategory::Archives, true, false};
    }
    if (len >= 8 && std::memcmp(data, "Rar!\x1A\x07\x01\x00", 8) == 0) {
        return {"RAR5 Archive", ".rar", FileCategory::Archives, true, false};
    }
    if (len >= 7 && std::memcmp(data, "Rar!\x1A\x07\x00", 7) == 0) {
        return {"RAR Archive", ".rar", FileCategory::Archives, true, false};
    }
    if (len >= 10 && data[0] == 0x1F && data[1] == 0x8B && data[2] == 0x08) {
        return {"GZIP Compressed Archive", ".gz", FileCategory::Archives, true, false};
    }
    if (len >= 10 && std::memcmp(data, "BZh", 3) == 0 && data[3] >= '1' && data[3] <= '9' &&
        std::memcmp(data + 4, "\x31\x41\x59\x26\x53\x59", 6) == 0) {
        return {"BZIP2 Compressed Archive", ".bz2", FileCategory::Archives, true, false};
    }
    if (len >= 12 && std::memcmp(data, "\xFD\x37\x7A\x58\x5A\x00", 6) == 0) {
        return {"XZ Compressed Archive", ".xz", FileCategory::Archives, true, false};
    }
    if (len >= 8 && data[0] == 0x28 && data[1] == 0xB5 && data[2] == 0x2F && data[3] == 0xFD) {
        return {"Zstandard (ZSTD) Archive", ".zst", FileCategory::Archives, true, false};
    }
    if (len >= 265 && std::memcmp(data + 257, "ustar", 5) == 0) {
        return {"TAR Archive", ".tar", FileCategory::Archives, true, false};
    }
    if (starts_with(data, len, "!<arch>\ndebian-binary", 21)) {
        return {"Debian Package (DEB)", ".deb", FileCategory::Archives, true, false};
    }

    // --- Databases ---
    if (starts_with(data, len, "SQLite format 3\0", 16)) {
        return {"SQLite 3 Database", ".sqlite", FileCategory::Databases, true, false};
    }
    if (starts_with(data, len, "PGDMP", 5)) {
        return {"PostgreSQL Dump", ".pgdump", FileCategory::Databases, true, false};
    }

    // --- Disk Images ---
    if (len >= 72 && std::memcmp(data, "QFI\xFB", 4) == 0) {
        uint32_t ver = read_be32(data + 4);
        if (ver == 2 || ver == 3) {
            return {"QEMU QCOW2 Disk Image", ".qcow2", FileCategory::DiskImages, true, false};
        }
    }
    if (starts_with(data, len, "<<< Oracle VM VirtualBox Disk Image >>>", 39)) {
        return {"VirtualBox VDI Disk Image", ".vdi", FileCategory::DiskImages, true, false};
    }
    if (starts_with(data, len, "KDMV", 4)) {
        return {"VMware VMDK Disk Image", ".vmdk", FileCategory::DiskImages, true, false};
    }
    if (starts_with(data, len, "hsqs", 4)) {
        return {"SquashFS Filesystem Image", ".squashfs", FileCategory::DiskImages, true, false};
    }

    // --- Executables & Binaries (frequently extensionless on Linux!) ---
    if (len >= 52 && std::memcmp(data, "\x7F" "ELF", 4) == 0 &&
        (data[4] == 1 || data[4] == 2) && (data[5] == 1 || data[5] == 2)) {
        uint16_t e_type = (data[5] == 1) ? read_le16(data + 16) : read_be16(data + 16);
        std::string kind = (data[4] == 2) ? "ELF 64-bit " : "ELF 32-bit ";
        if (e_type == 3) kind += "Shared Object / PIE Binary";
        else if (e_type == 2) kind += "Executable";
        else kind += "Object Binary";
        return {kind, "", FileCategory::Executables, true, false};
    }
    if (len >= 64 && data[0] == 'M' && data[1] == 'Z') {
        uint32_t pe_off = read_le32(data + 60);
        if (pe_off + 4 <= len && std::memcmp(data + pe_off, "PE\0\0", 4) == 0) {
            return {"Windows PE Executable", ".exe", FileCategory::Executables, true, false};
        }
    }
    if (starts_with(data, len, "\x00" "asm\x01\x00\x00\x00", 8)) {
        return {"WebAssembly Module", ".wasm", FileCategory::Executables, true, false};
    }

    // --- Text, Scripts & Extensionless Files ---
    size_t text_len = 0;
    if (is_plausible_text_block(data, len, &text_len)) {
        std::string sample(reinterpret_cast<const char*>(data), std::min<size_t>(text_len, 256));

        if (sample.rfind("#!", 0) == 0) {
            auto nl = sample.find('\n');
            std::string first_line = sample.substr(0, nl == std::string::npos ? sample.size() : nl);
            if (first_line.find("python") != std::string::npos) {
                return {"Python Script", ".py", FileCategory::ScriptsAndText, true, true};
            }
            if (first_line.find("bash") != std::string::npos || first_line.find("/sh") != std::string::npos) {
                return {"Shell Script", ".sh", FileCategory::ScriptsAndText, true, true};
            }
            if (first_line.find("perl") != std::string::npos) {
                return {"Perl Script", ".pl", FileCategory::ScriptsAndText, true, true};
            }
            if (first_line.find("node") != std::string::npos) {
                return {"Node.js Script", ".js", FileCategory::ScriptsAndText, true, true};
            }
            return {"Executable Script", ".sh", FileCategory::ScriptsAndText, true, true};
        }
        if (sample.find("-----BEGIN ") != std::string::npos) {
            return {"PEM Key / Certificate", ".pem", FileCategory::ScriptsAndText, true, true};
        }
        if (sample.rfind("ssh-rsa ", 0) == 0 || sample.rfind("ssh-ed25519 ", 0) == 0) {
            return {"SSH Public Key", ".pub", FileCategory::ScriptsAndText, true, true};
        }
        if (sample.rfind("<?xml", 0) == 0) {
            if (sample.find("<svg") != std::string::npos) {
                return {"SVG Vector Image", ".svg", FileCategory::Images, true, true};
            }
            return {"XML Document", ".xml", FileCategory::ScriptsAndText, true, true};
        }
        if (sample.rfind("<svg", 0) == 0) {
            return {"SVG Vector Image", ".svg", FileCategory::Images, true, true};
        }
        if (sample.rfind("<!DOCTYPE html", 0) == 0 || sample.rfind("<!doctype html", 0) == 0 ||
            sample.rfind("<html", 0) == 0) {
            return {"HTML Document", ".html", FileCategory::Documents, true, true};
        }
        // Leading whitespace trimmed check for JSON
        size_t ns = sample.find_first_not_of(" \t\r\n");
        if (ns != std::string::npos && (sample[ns] == '{' || sample[ns] == '[') &&
            sample.find('\"') != std::string::npos && sample.find(':') != std::string::npos) {
            return {"JSON Data", ".json", FileCategory::ScriptsAndText, true, true};
        }

        // If filename hint has a known text extension, preserve it
        if (!filename_hint.empty()) {
            auto by_name = classify_by_filename_only(filename_hint);
            if (by_name.confident) return by_name;
        }
        return {"Plain Text File", ".txt", FileCategory::ScriptsAndText, true, true};
    }

    // Fallback to filename hint if magic didn't match
    if (!filename_hint.empty()) {
        auto by_name = classify_by_filename_only(filename_hint);
        if (by_name.confident) return by_name;
    }

    return {"Binary File", "", FileCategory::Other, false, false};
}

ContentClassification classify_by_filename_only(const std::string& filename) {
    std::string ext = lowercase_ext(filename);
    if (ext.empty()) {
        return {"Extensionless File", "", FileCategory::Other, false, false};
    }
    if (ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".gif" ||
        ext == ".webp" || ext == ".bmp" || ext == ".tif" || ext == ".tiff" || ext == ".svg" || ext == ".heic") {
        return {"Image (" + ext + ")", ext, FileCategory::Images, true, false};
    }
    if (ext == ".mp4" || ext == ".mkv" || ext == ".avi" || ext == ".mov" ||
        ext == ".webm" || ext == ".wmv" || ext == ".flv" || ext == ".m4v") {
        return {"Video (" + ext + ")", ext, FileCategory::Videos, true, false};
    }
    if (ext == ".mp3" || ext == ".flac" || ext == ".wav" || ext == ".ogg" ||
        ext == ".m4a" || ext == ".aac" || ext == ".opus") {
        return {"Audio (" + ext + ")", ext, FileCategory::Audio, true, false};
    }
    if (ext == ".pdf" || ext == ".doc" || ext == ".docx" || ext == ".xls" ||
        ext == ".xlsx" || ext == ".ppt" || ext == ".pptx" || ext == ".odt" ||
        ext == ".rtf" || ext == ".epub") {
        return {"Document (" + ext + ")", ext, FileCategory::Documents, true, false};
    }
    if (ext == ".zip" || ext == ".tar" || ext == ".gz" || ext == ".tgz" ||
        ext == ".bz2" || ext == ".xz" || ext == ".zst" || ext == ".7z" ||
        ext == ".rar" || ext == ".deb" || ext == ".rpm") {
        return {"Archive (" + ext + ")", ext, FileCategory::Archives, true, false};
    }
    if (ext == ".iso" || ext == ".img" || ext == ".qcow2" || ext == ".vdi" || ext == ".vmdk") {
        return {"Disk Image (" + ext + ")", ext, FileCategory::DiskImages, true, false};
    }
    if (ext == ".db" || ext == ".sqlite" || ext == ".sqlite3" || ext == ".sql") {
        return {"Database (" + ext + ")", ext, FileCategory::Databases, true, false};
    }
    if (ext == ".txt" || ext == ".md" || ext == ".csv" || ext == ".json" ||
        ext == ".xml" || ext == ".yaml" || ext == ".yml" || ext == ".toml" ||
        ext == ".ini" || ext == ".conf" || ext == ".log" || ext == ".sh" ||
        ext == ".py" || ext == ".c" || ext == ".cpp" || ext == ".h" ||
        ext == ".hpp" || ext == ".rs" || ext == ".go" || ext == ".js" || ext == ".ts") {
        return {"Text / Source (" + ext + ")", ext, FileCategory::ScriptsAndText, true, true};
    }
    if (ext == ".exe" || ext == ".dll" || ext == ".so" || ext == ".bin" || ext == ".appimage") {
        return {"Executable / Binary (" + ext + ")", ext, FileCategory::Executables, true, false};
    }
    return {"File (" + ext + ")", ext, FileCategory::Other, false, false};
}

} // namespace oer
