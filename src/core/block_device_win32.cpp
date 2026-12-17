// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#ifdef _WIN32

#include "core/block_device.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <mutex>
#include <vector>

namespace oer {

namespace {

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(needed, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), w.data(), needed);
    return w;
}

std::string wide_to_utf8(const wchar_t* ws) {
    if (!ws || !*ws) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 1) return {};
    std::string out(static_cast<size_t>(needed - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, out.data(), needed - 1, nullptr, nullptr);
    return out;
}

std::string trim_ascii(std::string s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

// Query drive size and hardware model using a 0-access metadata handle so drive sizes
// and vendor/product names display even when the GUI/CLI is launched without elevation.
bool query_win32_device_metadata(const std::string& dev_path,
                                 uint64_t& size_out,
                                 std::string& model_out) {
    size_out = 0;
    model_out.clear();
    std::wstring wpath = utf8_to_wide(dev_path);
    HANDLE h = CreateFileW(
        wpath.c_str(),
        0, // metadata-only query (succeeds without Administrator privileges)
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    DWORD returned = 0;
    GET_LENGTH_INFORMATION len_info{};
    if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0,
                        &len_info, sizeof(len_info), &returned, nullptr)) {
        size_out = static_cast<uint64_t>(len_info.Length.QuadPart);
    }
    if (size_out == 0) {
        DISK_GEOMETRY_EX geom{};
        if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0,
                            &geom, sizeof(geom), &returned, nullptr)) {
            size_out = static_cast<uint64_t>(geom.DiskSize.QuadPart);
        }
    }

    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;
    uint8_t prop_buf[1024]{};
    if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                        prop_buf, sizeof(prop_buf), &returned, nullptr) &&
        returned >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(prop_buf);
        auto safe_str = [&](DWORD off) -> std::string {
            if (off == 0 || off >= returned) return {};
            const char* p = reinterpret_cast<const char*>(prop_buf + off);
            size_t max_n = returned - off;
            size_t n = 0;
            while (n < max_n && p[n] != '\0') ++n;
            return trim_ascii(std::string(p, n));
        };
        std::string vendor = safe_str(desc->VendorIdOffset);
        std::string product = safe_str(desc->ProductIdOffset);
        if (!vendor.empty() && !product.empty() && product.rfind(vendor, 0) != 0) {
            model_out = vendor + " " + product;
        } else if (!product.empty()) {
            model_out = product;
        } else {
            model_out = vendor;
        }
    }

    CloseHandle(h);
    return true;
}

class Win32BlockDevice : public BlockDevice {
public:
    Win32BlockDevice(HANDLE handle, uint64_t size_bytes, uint32_t sector_sz,
                     bool is_raw_device, std::string dev_path)
        : handle_(handle),
          size_(size_bytes),
          sector_size_(sector_sz),
          is_raw_(is_raw_device),
          path_(std::move(dev_path)) {}

    ~Win32BlockDevice() override {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
    }

    size_t read_at(uint64_t offset, void* buffer, size_t length) const override {
        if (handle_ == INVALID_HANDLE_VALUE || offset >= size_ || length == 0) return 0;
        uint64_t avail = size_ - offset;
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(length, avail));

        std::lock_guard<std::mutex> lock(io_mutex_);

        if (!is_raw_) {
            return read_raw_unlocked(offset, buffer, to_read);
        }

        // Raw Windows disk/volume handles require sector-aligned offsets and sizes
        uint64_t aligned_off = (offset / sector_size_) * sector_size_;
        uint64_t head_pad = offset - aligned_off;
        uint64_t aligned_len = ((head_pad + to_read + sector_size_ - 1) / sector_size_) * sector_size_;

        std::vector<uint8_t> bounce(static_cast<size_t>(aligned_len));
        size_t got = read_raw_unlocked(aligned_off, bounce.data(), bounce.size());
        if (got <= head_pad) return 0;
        size_t copy_len = std::min<size_t>(to_read, got - static_cast<size_t>(head_pad));
        std::memcpy(buffer, bounce.data() + head_pad, copy_len);
        return copy_len;
    }

    uint64_t size() const override { return size_; }
    uint32_t sector_size() const override { return sector_size_; }
    std::string path() const override { return path_; }
    bool is_open() const override { return handle_ != INVALID_HANDLE_VALUE; }

private:
    size_t read_raw_unlocked(uint64_t offset, void* buffer, size_t length) const {
        LARGE_INTEGER li{};
        li.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(handle_, li, nullptr, FILE_BEGIN)) {
            return 0;
        }
        auto* dst = static_cast<uint8_t*>(buffer);
        size_t total = 0;
        while (total < length) {
            DWORD chunk = static_cast<DWORD>(std::min<size_t>(length - total, 16ULL * 1024 * 1024));
            DWORD got = 0;
            if (!ReadFile(handle_, dst + total, chunk, &got, nullptr) || got == 0) {
                break;
            }
            total += got;
        }
        return total;
    }

    HANDLE handle_ = INVALID_HANDLE_VALUE;
    uint64_t size_ = 0;
    uint32_t sector_size_ = 512;
    bool is_raw_ = false;
    std::string path_;
    mutable std::mutex io_mutex_;
};

} // namespace

std::shared_ptr<BlockDevice> BlockDevice::open(const std::string& path, std::string& error_out) {
    error_out.clear();
    std::wstring wpath = utf8_to_wide(path);
    bool is_raw = (path.rfind("\\\\.\\", 0) == 0);

    HANDLE h = CreateFileW(
        wpath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);

    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            error_out = "Access denied opening '" + path +
                        "'. Run Last Writes as Administrator for low-level raw disk access.";
        } else {
            error_out = "Failed to open '" + path + "' (Win32 error " + std::to_string(err) + ").";
        }
        return nullptr;
    }

    uint64_t size_bytes = 0;
    uint32_t sector_sz = 512;

    if (is_raw) {
        GET_LENGTH_INFORMATION len_info{};
        DWORD returned = 0;
        if (DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0,
                            &len_info, sizeof(len_info), &returned, nullptr)) {
            size_bytes = static_cast<uint64_t>(len_info.Length.QuadPart);
        }
        DISK_GEOMETRY_EX geom{};
        if (DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0,
                            &geom, sizeof(geom), &returned, nullptr)) {
            if (geom.Geometry.BytesPerSector >= 512) {
                sector_sz = geom.Geometry.BytesPerSector;
            }
            if (size_bytes == 0) {
                size_bytes = static_cast<uint64_t>(geom.DiskSize.QuadPart);
            }
        }
    } else {
        LARGE_INTEGER fsz{};
        if (GetFileSizeEx(h, &fsz)) {
            size_bytes = static_cast<uint64_t>(fsz.QuadPart);
        }
    }

    if (size_bytes == 0) {
        CloseHandle(h);
        error_out = "Could not determine size of '" + path + "'.";
        return nullptr;
    }

    return std::make_shared<Win32BlockDevice>(h, size_bytes, sector_sz, is_raw, path);
}

std::vector<DeviceInfo> enumerate_block_devices() {
    std::vector<DeviceInfo> result;

    // 1. Enumerate physical drives (\\.\PhysicalDrive0 .. 31)
    for (int idx = 0; idx < 32; ++idx) {
        std::string dev_path = "\\\\.\\PhysicalDrive" + std::to_string(idx);
        uint64_t meta_size = 0;
        std::string meta_model;
        bool exists = query_win32_device_metadata(dev_path, meta_size, meta_model);
        if (!exists) {
            DWORD last_err = GetLastError();
            if (last_err == ERROR_FILE_NOT_FOUND || last_err == ERROR_PATH_NOT_FOUND) {
                continue;
            }
        }

        std::string err;
        auto dev = BlockDevice::open(dev_path, err);
        if (dev) {
            DeviceInfo info;
            info.path = dev_path;
            info.name = "PhysicalDrive" + std::to_string(idx);
            info.model = meta_model;
            info.size_bytes = dev->size();
            info.is_partition = false;
            info.is_readable = true;
            std::string lbl;
            std::string fs = probe_filesystem_type(*dev, 0, &lbl);
            if (!fs.empty()) {
                info.fs_type = fs;
                info.volume_label = lbl;
            }
            result.push_back(info);
        } else if (exists || err.find("Access denied") != std::string::npos) {
            DeviceInfo info;
            info.path = dev_path;
            info.name = "PhysicalDrive" + std::to_string(idx);
            info.model = meta_model;
            info.size_bytes = meta_size;
            info.is_partition = false;
            info.is_readable = false;
            info.permission_denied = (err.find("Access denied") != std::string::npos);
            result.push_back(info);
        }
    }

    // 2. Enumerate logical drive volumes (\\.\C:, \\.\D:, etc.)
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) continue;
        char letter = static_cast<char>('A' + i);
        std::string root_str = std::string(1, letter) + ":\\";
        std::wstring wroot = utf8_to_wide(root_str);
        UINT dtype = GetDriveTypeW(wroot.c_str());
        if (dtype != DRIVE_FIXED && dtype != DRIVE_REMOVABLE) continue;

        std::string vol_path = std::string("\\\\.\\") + letter + ":";
        DeviceInfo info;
        info.path = vol_path;
        info.name = std::string(1, letter) + ":";
        info.mount_point = root_str;
        info.is_partition = true;

        uint64_t meta_size = 0;
        std::string meta_model;
        if (query_win32_device_metadata(vol_path, meta_size, meta_model)) {
            info.size_bytes = meta_size;
            info.model = meta_model;
        }

        wchar_t vol_name[MAX_PATH]{};
        wchar_t fs_name[MAX_PATH]{};
        if (GetVolumeInformationW(wroot.c_str(), vol_name, MAX_PATH,
                                  nullptr, nullptr, nullptr, fs_name, MAX_PATH)) {
            info.volume_label = wide_to_utf8(vol_name);
            info.fs_type = wide_to_utf8(fs_name);
        }

        std::string err;
        auto dev = BlockDevice::open(vol_path, err);
        if (dev) {
            info.size_bytes = dev->size();
            info.is_readable = true;
            std::string lbl;
            std::string fs = probe_filesystem_type(*dev, 0, &lbl);
            if (!fs.empty()) {
                info.fs_type = fs;
                if (!lbl.empty()) info.volume_label = lbl;
            }
        } else if (err.find("Access denied") != std::string::npos) {
            info.permission_denied = true;
        }
        result.push_back(info);
    }

    return result;
}

bool is_same_underlying_device(const std::string& source_path, const std::string& dest_dir) {
    if (dest_dir.size() < 2 || dest_dir[1] != ':') return false;
    char dst_drive = static_cast<char>(std::toupper(static_cast<unsigned char>(dest_dir[0])));

    // Case 1: Source is a logical volume (e.g. \\.\C:)
    if (source_path.size() >= 6 && source_path.rfind("\\\\.\\", 0) == 0 && source_path[5] == ':') {
        char src_drive = static_cast<char>(std::toupper(static_cast<unsigned char>(source_path[4])));
        if (src_drive == dst_drive) return true;
    }

    // Case 2: Source is a physical disk (e.g. \\.\PhysicalDriveN) — check if dest drive letter
    // spans any extent on PhysicalDriveN via IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS.
    static constexpr const char* kPhysPrefix = "\\\\.\\PhysicalDrive";
    constexpr size_t kPhysPrefixLen = 17;
    if (source_path.size() > kPhysPrefixLen && source_path.rfind(kPhysPrefix, 0) == 0) {
        DWORD src_disk_num = 0;
        try {
            src_disk_num = static_cast<DWORD>(std::stoul(source_path.substr(kPhysPrefixLen)));
        } catch (...) {
            return false;
        }

        std::wstring dst_vol = L"\\\\.\\" + std::wstring(1, static_cast<wchar_t>(dst_drive)) + L":";
        HANDLE h = CreateFileW(
            dst_vol.c_str(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            uint8_t ext_buf[512]{};
            DWORD returned = 0;
            bool match = false;
            if (DeviceIoControl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0,
                                ext_buf, sizeof(ext_buf), &returned, nullptr) &&
                returned >= sizeof(VOLUME_DISK_EXTENTS)) {
                const auto* vde = reinterpret_cast<const VOLUME_DISK_EXTENTS*>(ext_buf);
                for (DWORD i = 0; i < vde->NumberOfDiskExtents; ++i) {
                    if ((reinterpret_cast<const uint8_t*>(&vde->Extents[i + 1]) <= ext_buf + returned) &&
                        vde->Extents[i].DiskNumber == src_disk_num) {
                        match = true;
                        break;
                    }
                }
            }
            CloseHandle(h);
            if (match) return true;
        }
    }

    return false;
}

} // namespace oer

#endif // _WIN32
