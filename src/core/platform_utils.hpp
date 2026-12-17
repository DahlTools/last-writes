// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Last Writes Contributors

#pragma once

#include <cstdlib>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#ifndef _WIN32
#include <pwd.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace oer {

// Convert a UTF-8 std::string (e.g. from GTK 4 GFile or ext4/NTFS/exFAT/FAT32 metadata)
// into a native std::filesystem::path (UTF-16 wchar_t on Windows, UTF-8 char on Linux)
// without falling back to the legacy Windows ANSI code page.
inline std::filesystem::path utf8_path(std::string_view s) {
#ifdef _WIN32
    std::u8string u8(reinterpret_cast<const char8_t*>(s.data()), s.size());
    return std::filesystem::path(u8);
#else
    return std::filesystem::path(s);
#endif
}

inline std::string path_to_utf8(const std::filesystem::path& p) {
#ifdef _WIN32
    std::u8string u8 = p.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
#else
    return p.string();
#endif
}

// When launched via `sudo` or `pkexec` on Linux for raw /dev/* access, restore
// ownership of created recovered files, directories, and saved .oerscan files
// back to the invoking non-root user instead of leaving them root-owned.
inline void restore_invoking_user_ownership(const std::filesystem::path& p) {
#ifndef _WIN32
    if (::geteuid() != 0) return;

    uid_t uid = static_cast<uid_t>(-1);
    gid_t gid = static_cast<gid_t>(-1);

    if (const char* suid = std::getenv("SUDO_UID"); suid && *suid) {
        uid = static_cast<uid_t>(std::strtoul(suid, nullptr, 10));
        if (const char* sgid = std::getenv("SUDO_GID"); sgid && *sgid) {
            gid = static_cast<gid_t>(std::strtoul(sgid, nullptr, 10));
        }
    } else if (const char* puid = std::getenv("PKEXEC_UID"); puid && *puid) {
        uid = static_cast<uid_t>(std::strtoul(puid, nullptr, 10));
    }

    if (uid == static_cast<uid_t>(-1) || uid == 0) return;
    if (gid == static_cast<gid_t>(-1)) {
        if (struct passwd* pw = ::getpwuid(uid)) {
            gid = pw->pw_gid;
        } else {
            gid = uid;
        }
    }
    if (::chown(p.c_str(), uid, gid) != 0) {
        // Best-effort ownership restore; ignore on filesystems like FAT/exFAT/NTFS
    }
#else
    (void)p;
#endif
}

// Create directories recursively and ensure every newly created segment is owned
// by the invoking user when running under sudo/pkexec.
inline bool create_directories_for_user(const std::filesystem::path& dir, std::error_code& ec) {
    namespace fs = std::filesystem;
    if (fs::exists(dir, ec)) return true;

    std::vector<fs::path> to_chown;
    fs::path cur = dir;
    while (!cur.empty() && cur != cur.root_path() && !fs::exists(cur, ec)) {
        to_chown.push_back(cur);
        cur = cur.parent_path();
    }

    bool ok = fs::create_directories(dir, ec);
    if (!ec) {
        for (auto it = to_chown.rbegin(); it != to_chown.rend(); ++it) {
            restore_invoking_user_ownership(*it);
        }
    }
    return ok || fs::exists(dir, ec);
}

} // namespace oer
