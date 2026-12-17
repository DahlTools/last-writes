cmake_minimum_required(VERSION 3.16)
if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()
project(LastWrites VERSION 1.4.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Use static MSVC runtime in Release builds so Windows .exe binaries run standalone
# on any Windows 10/11 PC or recovery USB without requiring VC++ Redistributable DLLs.
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

option(BUILD_GUI "Build the desktop GUI application (native Win32 on Windows, GTK 4 on Linux)" ON)
option(BUILD_CLI "Build the command-line tool" ON)
option(BUILD_TESTS "Build the automated test suite" ON)

if(MSVC)
    add_compile_options(/W4 /permissive- /utf-8)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# Large file support (64-bit offsets on all platforms)
add_compile_definitions(_FILE_OFFSET_BITS=64 _LARGEFILE64_SOURCE)

# Core cross-platform recovery library (zero GUI dependencies)
set(CORE_SOURCES
    src/core/block_device.cpp
    src/core/partition_table.cpp
    src/core/file_signatures.cpp
    src/core/ext4_scanner.cpp
    src/core/jbd2_journal.cpp
    src/core/ntfs_scanner.cpp
    src/core/exfat_scanner.cpp
    src/core/fat32_scanner.cpp
    src/core/raw_carver.cpp
    src/core/recovery_model.cpp
    src/core/recovery_engine.cpp
    src/core/scan_session.cpp
)

if(WIN32)
    list(APPEND CORE_SOURCES src/core/block_device_win32.cpp)
else()
    list(APPEND CORE_SOURCES src/core/block_device_linux.cpp)
endif()

add_library(lastwrites_core STATIC ${CORE_SOURCES})
target_include_directories(lastwrites_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)

find_package(Threads REQUIRED)
target_link_libraries(lastwrites_core PUBLIC Threads::Threads)

# CLI tool
if(BUILD_CLI)
    add_executable(last-writes-cli src/cli/main.cpp)
    target_link_libraries(last-writes-cli PRIVATE lastwrites_core)
endif()

# Desktop GUI: Native zero-dependency Win32 GUI on Windows; GTK 4 GUI on Linux
if(BUILD_GUI)
    if(WIN32)
        add_executable(last-writes WIN32
            src/gui_win32/main_win32.cpp
            src/gui_win32/app_window_win32.cpp
            src/gui_win32/last_writes.rc
        )
        target_compile_definitions(last-writes PRIVATE UNICODE _UNICODE NOMINMAX)
        target_link_libraries(last-writes PRIVATE
            lastwrites_core
            comctl32
            uxtheme
            gdiplus
            shlwapi
            ole32
            shell32
            uuid
            advapi32
        )
        if(MINGW)
            target_link_options(last-writes PRIVATE -municode -static-libgcc -static-libstdc++)
        endif()
    else()
        find_package(PkgConfig REQUIRED)
        pkg_check_modules(GTK4 REQUIRED IMPORTED_TARGET gtk4)

        add_executable(last-writes
            src/gui/main.cpp
            src/gui/app_window.cpp
            src/gui/tree_item.cpp
        )
        target_link_libraries(last-writes PRIVATE lastwrites_core PkgConfig::GTK4)

        install(TARGETS last-writes RUNTIME DESTINATION bin)
        install(FILES assets/org.lastwrites.app.desktop DESTINATION share/applications)
        install(FILES assets/icons/hicolor/256x256/apps/org.lastwrites.app.png
                DESTINATION share/icons/hicolor/256x256/apps)
    endif()
endif()

# Automated Test Suite
if(BUILD_TESTS)
    enable_testing()
    add_executable(lastwrites_tests tests/test_recovery.cpp)
    target_link_libraries(lastwrites_tests PRIVATE lastwrites_core)
    add_test(NAME lastwrites_tests COMMAND lastwrites_tests)
endif()
