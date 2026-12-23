#pragma once
#include <windows.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>
#include "config_file.h"

// Installs the bundled DLLs and support files into a directory shared by every
// instance. A running game keeps its DLLs locked, so files that already match
// are used as they are, and a different build goes to a directory of its own.
namespace PayloadInstall {
struct File {
    std::wstring name;
    std::vector<uint8_t> data;
};
struct Result {
    std::filesystem::path directory;
    std::vector<std::filesystem::path> installed;
    std::vector<std::string> errors;
};
struct Dlls {
    std::vector<std::filesystem::path> paths;
    std::vector<std::string> missing; // Bundled DLLs that could not be extracted.
};

inline bool matches(const std::filesystem::path& path, const std::vector<uint8_t>& data) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input.is_open() || input.tellg() != static_cast<std::streamoff>(data.size())) return false;
    input.seekg(0);
    std::vector<uint8_t> existing(data.size());
    if (!existing.empty())
        input.read(reinterpret_cast<char*>(existing.data()), static_cast<std::streamsize>(existing.size()));
    return input.good() && existing == data;
}

inline bool isLocked(const std::filesystem::path& path) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        CloseHandle(file);
        return false;
    }
    const DWORD error = GetLastError();
    return error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND;
}

inline void writeFile(const std::filesystem::path& path, const std::vector<uint8_t>& data) {
    ConfigFile::write(path, std::string(data.begin(), data.end()));
}

// The directory is named after these files, so a program that keeps every new file open, which stops the rename,
// does not have to stop the installation too.
inline void writeNamedFile(const std::filesystem::path& path, const std::vector<uint8_t>& data) {
    try {
        writeFile(path, data);
    } catch (const std::exception&) {
        HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS,
                                  FILE_ATTRIBUTE_NORMAL, nullptr);
        DWORD written = 0;
        const bool ok = file != INVALID_HANDLE_VALUE &&
            WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) && written == data.size();
        const DWORD error = GetLastError();
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        if (!ok) throw std::runtime_error("Windows error " + std::to_string(error));
    }
}

// Tries to open a DLL as Windows does to load it, and waits while another program, such as a virus scanner, does not
// share it. Returns the Windows error, or 0.
inline DWORD waitUntilLoadable(const std::filesystem::path& dll, ULONGLONG deadline) {
    for (;;) {
        HANDLE file = CreateFileW(dll.c_str(), GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file != INVALID_HANDLE_VALUE) {
            CloseHandle(file);
            return ERROR_SUCCESS;
        }
        const DWORD error = GetLastError();
        if (error != ERROR_SHARING_VIOLATION || GetTickCount64() >= deadline) return error;
        Sleep(50);
    }
}

// All files must end up in one directory: Toolscreen.dll looks for its Vulkan
// layer manifest beside itself.
inline bool tryInstallAll(const std::filesystem::path& directory, const std::vector<File>& files, std::string& reason) {
    try {
        std::filesystem::create_directories(directory);
        std::vector<const File*> outdated;
        for (const auto& file : files)
            if (!matches(directory / file.name, file.data)) outdated.push_back(&file);
        // Check every file before replacing any, so a locked one does not leave a mix of two builds.
        for (const auto* file : outdated) {
            if (isLocked(directory / file->name)) {
                reason = "the installed files belong to another build and are in use";
                return false;
            }
        }
        for (const auto* file : outdated) {
            try {
                writeFile(directory / file->name, file->data);
            } catch (const std::exception& error) {
                reason = std::filesystem::path(file->name).u8string() + ": " + error.what();
                return false;
            }
        }
        return true;
    } catch (const std::exception& error) {
        reason = error.what();
        return false;
    }
}

inline std::wstring buildDirectoryName(const std::vector<File>& files) {
    uint64_t hash = 14695981039346656037ull;
    auto add = [&hash](const void* bytes, size_t size) {
        for (size_t i = 0; i < size; ++i) {
            hash ^= static_cast<const uint8_t*>(bytes)[i];
            hash *= 1099511628211ull;
        }
    };
    for (const auto& file : files) {
        add(file.name.data(), file.name.size() * sizeof(wchar_t));
        add(file.data.data(), file.data.size());
    }
    wchar_t name[17];
    swprintf_s(name, L"%016llx", static_cast<unsigned long long>(hash));
    return name;
}

inline Result install(const std::filesystem::path& sharedDirectory, const std::vector<File>& files) {
    Result result;
    std::string reason;
    if (tryInstallAll(sharedDirectory, files, reason)) {
        result.directory = sharedDirectory;
        for (const auto& file : files) result.installed.push_back(sharedDirectory / file.name);
        return result;
    }
    result.errors.push_back("Not using the shared directory: " + reason);
    result.directory = sharedDirectory / buildDirectoryName(files);
    std::error_code ignored;
    std::filesystem::create_directories(result.directory, ignored);
    for (const auto& file : files) {
        const auto path = result.directory / file.name;
        try {
            if (!matches(path, file.data)) writeNamedFile(path, file.data);
            result.installed.push_back(path);
        } catch (const std::exception& error) {
            result.errors.push_back("Failed to extract " + path.filename().u8string() + ": " + error.what());
        }
    }
    return result;
}
}
