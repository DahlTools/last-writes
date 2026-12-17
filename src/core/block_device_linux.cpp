// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#include "core/block_device.hpp"
#include "core/endian_utils.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <linux/fs.h>
#include <map>
#include <sstream>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace oer {

namespace {

class LinuxBlockDevice : public BlockDevice {
public:
    LinuxBlockDevice(int fd, uint64_t size_bytes, uint32_t sector_sz, std::string dev_path)
        : fd_(fd), size_(size_bytes), sector_size_(sector_sz), path_(std::move(dev_path)) {}

    ~LinuxBlockDevice() override {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

    size_t read_at(uint64_t offset, void* buffer, size_t length) const override {
        if (fd_ < 0 || offset >= size_ || length == 0) return 0;
        uint64_t avail = size_ - offset;
        size_t to_read = static_cast<size_t>(std::min<uint64_t>(length, avail));
        auto* dst = static_cast<uint8_t*>(buffer);
        size_t total = 0;

        while (total < to_read) {
            ssize_t n = ::pread64(fd_, dst + total, to_read - total,
                                  static_cast<off64_t>(offset + total));
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            total += static_cast<size_t>(n);
        }
        return total;
    }

    uint64_t size() const override { return size_; }
    uint32_t sector_size() const override { return sector_size_; }
    std::string path() const override { return path_; }
    bool is_open() const override { return fd_ >= 0; }

    void advise_sequential() const override {
        if (fd_ >= 0) {
            (void)::posix_fadvise(fd_, 0, 0, POSIX_FADV_SEQUENTIAL);
        }
    }

    void advise_dontneed(uint64_t offset, uint64_t length) const override {
        if (fd_ >= 0 && length > 0 && offset < size_) {
            uint64_t clamped = std::min<uint64_t>(length, size_ - offset);
            (void)::posix_fadvise(fd_, static_cast<off_t>(offset),
                                  static_cast<off_t>(clamped), POSIX_FADV_DONTNEED);
        }
    }

private:
    int fd_ = -1;
    uint64_t size_ = 0;
    uint32_t sector_size_ = 512;
    std::string path_;
};

std::string read_sysfs_line(const std::string& p) {
    std::ifstream f(p);
    if (!f) return "";
    std::string line;
    std::getline(f, line);
    while (!line.empty() && (line.back() == '\n' || line.back() == '\r' || line.back() == ' ')) {
        line.pop_back();
    }
    return line;
}

std::map<std::string, std::string> read_mounts() {
    std::map<std::string, std::string> mounts;
    std::ifstream f("/proc/mounts");
    std::string line;
    while (std::getline(f, line)) {
        std::istringstream iss(line);
        std::string dev, mnt;
        if (iss >> dev >> mnt) {
            if (dev.rfind("/dev/", 0) == 0) {
                char resolved[PATH_MAX];
                if (::realpath(dev.c_str(), resolved)) {
                    mounts[resolved] = mnt;
                }
                mounts[dev] = mnt;
            }
        }
    }
    return mounts;
}

std::map<std::string, std::pair<std::string, std::string>> read_blkid_udev_hints() {
    // Parse /run/udev/data/b<maj>:<min> for ID_FS_TYPE and ID_FS_LABEL without requiring root
    std::map<std::string, std::pair<std::string, std::string>> hints;
    DIR* dir = ::opendir("/run/udev/data");
    if (!dir) return hints;
    while (struct dirent* ent = ::readdir(dir)) {
        if (ent->d_name[0] != 'b') continue;
        std::string full = std::string("/run/udev/data/") + ent->d_name;
        std::ifstream f(full);
        std::string line, dev_key(ent->d_name + 1), fs_type, fs_label;
        while (std::getline(f, line)) {
            if (line.rfind("E:ID_FS_TYPE=", 0) == 0) {
                fs_type = line.substr(13);
            } else if (line.rfind("E:ID_FS_LABEL=", 0) == 0) {
                fs_label = line.substr(14);
            }
        }
        if (!fs_type.empty() || !fs_label.empty()) {
            hints[dev_key] = {fs_type, fs_label};
        }
    }
    ::closedir(dir);
    return hints;
}

} // namespace

std::shared_ptr<BlockDevice> BlockDevice::open(const std::string& path, std::string& error_out) {
    error_out.clear();
    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_LARGEFILE
    flags |= O_LARGEFILE;
#endif
    int fd = ::open(path.c_str(), flags);
    if (fd < 0) {
        int e = errno;
        if (e == EACCES || e == EPERM) {
            error_out = "Permission denied opening '" + path +
                        "'. Low-level raw disk access on Linux requires root privileges "
                        "(run with sudo or pkexec), or open a readable disk image file (.img/.dd).";
        } else {
            error_out = "Failed to open '" + path + "': " + std::strerror(e);
        }
        return nullptr;
    }

    struct stat64 st{};
    if (::fstat64(fd, &st) != 0) {
        error_out = "Failed to stat '" + path + "': " + std::strerror(errno);
        ::close(fd);
        return nullptr;
    }

    uint64_t size_bytes = 0;
    uint32_t sector_sz = 512;

    if (S_ISBLK(st.st_mode)) {
        if (::ioctl(fd, BLKGETSIZE64, &size_bytes) != 0) {
            error_out = "Failed to query block device size for '" + path + "': " + std::strerror(errno);
            ::close(fd);
            return nullptr;
        }
        int ss = 512;
        if (::ioctl(fd, BLKSSZGET, &ss) == 0 && ss >= 512 && ss <= 65536) {
            sector_sz = static_cast<uint32_t>(ss);
        }
    } else if (S_ISREG(st.st_mode)) {
        size_bytes = static_cast<uint64_t>(st.st_size);
    } else {
        error_out = "'" + path + "' is neither a block device nor a regular disk image file.";
        ::close(fd);
        return nullptr;
    }

    if (size_bytes == 0) {
        error_out = "'" + path + "' has zero size.";
        ::close(fd);
        return nullptr;
    }

    return std::make_shared<LinuxBlockDevice>(fd, size_bytes, sector_sz, path);
}

std::vector<DeviceInfo> enumerate_block_devices() {
    std::vector<DeviceInfo> result;
    auto mounts = read_mounts();
    auto udev_hints = read_blkid_udev_hints();

    DIR* dir = ::opendir("/sys/block");
    if (!dir) return result;

    std::vector<std::string> block_names;
    while (struct dirent* ent = ::readdir(dir)) {
        std::string name = ent->d_name;
        if (name == "." || name == "..") continue;
        // Skip ram/zram virtual devices; keep sd*, nvme*, vd*, hd*, mmcblk*, loop*, dm-*
        if (name.rfind("ram", 0) == 0 || name.rfind("zram", 0) == 0) continue;
        block_names.push_back(name);
    }
    ::closedir(dir);
    std::sort(block_names.begin(), block_names.end());

    auto build_info = [&](const std::string& dev_name,
                          const std::string& sys_dir,
                          const std::string& model,
                          bool is_part) -> DeviceInfo {
        DeviceInfo info;
        info.name = dev_name;
        info.path = "/dev/" + dev_name;
        info.model = model;
        info.is_partition = is_part;

        std::string sectors_str = read_sysfs_line(sys_dir + "/size");
        if (!sectors_str.empty()) {
            try {
                info.size_bytes = std::stoull(sectors_str) * 512ULL;
            } catch (...) {
                info.size_bytes = 0;
            }
        }

        auto mit = mounts.find(info.path);
        if (mit != mounts.end()) {
            info.mount_point = mit->second;
        }

        std::string dev_num = read_sysfs_line(sys_dir + "/dev");
        auto uit = udev_hints.find(dev_num);
        if (uit != udev_hints.end()) {
            info.fs_type = uit->second.first;
            info.volume_label = uit->second.second;
        }

        int test_fd = ::open(info.path.c_str(), O_RDONLY | O_CLOEXEC);
        if (test_fd >= 0) {
            info.is_readable = true;
            ::close(test_fd);
            std::string err;
            auto bdev = BlockDevice::open(info.path, err);
            if (bdev) {
                if (info.size_bytes == 0) info.size_bytes = bdev->size();
                std::string lbl;
                std::string detected_fs = probe_filesystem_type(*bdev, 0, &lbl);
                if (!detected_fs.empty()) {
                    info.fs_type = detected_fs;
                    if (!lbl.empty()) info.volume_label = lbl;
                }
            }
        } else if (errno == EACCES || errno == EPERM) {
            info.permission_denied = true;
        }
        return info;
    };

    for (const auto& blk : block_names) {
        std::string sys_blk = "/sys/block/" + blk;
        std::string sectors_str = read_sysfs_line(sys_blk + "/size");
        if (sectors_str.empty() || sectors_str == "0") continue;

        std::string model = read_sysfs_line(sys_blk + "/device/model");
        std::string dm_name = read_sysfs_line(sys_blk + "/dm/name");
        DeviceInfo disk_info = build_info(blk, sys_blk, model, false);
        if (!dm_name.empty()) {
            std::string mapper_path = "/dev/mapper/" + dm_name;
            struct stat64 mst{};
            if (::stat64(mapper_path.c_str(), &mst) == 0) {
                disk_info.path = mapper_path;
                disk_info.name = dm_name;
                if (disk_info.model.empty()) disk_info.model = blk;
            }
        }
        result.push_back(disk_info);

        // Enumerate child partitions
        DIR* pdir = ::opendir(sys_blk.c_str());
        if (!pdir) continue;
        std::vector<std::string> parts;
        while (struct dirent* pent = ::readdir(pdir)) {
            std::string pname = pent->d_name;
            if (pname.rfind(blk, 0) == 0 && pname != blk) {
                std::string pfile = sys_blk + "/" + pname + "/partition";
                if (!read_sysfs_line(pfile).empty()) {
                    parts.push_back(pname);
                }
            }
        }
        ::closedir(pdir);
        std::sort(parts.begin(), parts.end());
        for (const auto& p : parts) {
            result.push_back(build_info(p, sys_blk + "/" + p, model, true));
        }
    }

    return result;
}

bool is_same_underlying_device(const std::string& source_path, const std::string& dest_dir) {
    struct stat64 src_st{};
    struct stat64 dst_st{};
    if (::stat64(source_path.c_str(), &src_st) != 0) return false;
    if (::stat64(dest_dir.c_str(), &dst_st) != 0) return false;

    if (S_ISBLK(src_st.st_mode)) {
        // Direct match with partition device ID
        if (src_st.st_rdev == dst_st.st_dev) return true;
        // Also check if source is a whole disk (same major and minor within disk range)
        if (major(src_st.st_rdev) == major(dst_st.st_dev)) {
            // Check /sys/dev/block/<dst_maj>:<dst_min>/../dev == src_maj:src_min
            std::string dst_sys = "/sys/dev/block/" +
                std::to_string(major(dst_st.st_dev)) + ":" +
                std::to_string(minor(dst_st.st_dev)) + "/../dev";
            std::string parent_dev = read_sysfs_line(dst_sys);
            std::string src_dev = std::to_string(major(src_st.st_rdev)) + ":" +
                                  std::to_string(minor(src_st.st_rdev));
            if (parent_dev == src_dev) return true;
        }
    }
    return false;
}

} // namespace oer
