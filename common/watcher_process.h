#pragma once
#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <cwchar>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>
#include "process_tree.h"

namespace WatcherProcess {
// Compares paths without case, as Windows does.
struct PathLess {
    bool operator()(const std::wstring& a, const std::wstring& b) const {
        return CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()), b.c_str(), static_cast<int>(b.size()), TRUE) == CSTR_LESS_THAN;
    }
};

// The path with junctions and symbolic links resolved, or an empty string.
inline std::wstring resolveLinks(const std::filesystem::path& path) {
    std::error_code error;
    const auto resolved = std::filesystem::canonical(path, error);
    return error ? std::wstring() : resolved.wstring();
}

constexpr const wchar_t* LAUNCHER_ARG = L"--launcher";
constexpr long long WAIT_MS = 120 * 1000LL;
constexpr long long MAX_WAIT_MS = 30 * 60 * 1000LL;

struct Launcher {
    DWORD id = 0;
    ULONGLONG created = 0;
};

// The launcher that ran this pre-launch command, as an argument for the watcher. A cmd.exe in between exits
// together with this process, so it does not count.
inline std::wstring launcherArgument() {
    const auto processes = ProcessTree::snapshot();
    const auto find = [&](DWORD id) {
        return std::find_if(processes.begin(), processes.end(), [id](const ProcessTree::Process& process) { return process.id == id; });
    };
    auto child = find(GetCurrentProcessId());
    for (int depth = 0; child != processes.end() && depth < 8; ++depth) {
        const auto parent = find(child->parentId);
        if (parent == processes.end()) break;
        const auto created = ProcessTree::creationTime(parent->id);
        if (!created || !ProcessTree::isChildOf(child->id, parent->id)) break;
        if (_wcsicmp(parent->exeName.c_str(), L"cmd.exe") != 0)
            return L" " + std::wstring(LAUNCHER_ARG) + L" " + std::to_wstring(parent->id) + L":" + std::to_wstring(*created);
        child = parent;
    }
    return {};
}

inline Launcher parseLauncher(int argc, wchar_t* argv[]) {
    for (int i = 1; i + 1 < argc; ++i) {
        unsigned long id = 0;
        unsigned long long created = 0;
        if (_wcsicmp(argv[i], LAUNCHER_ARG) == 0 && swscanf_s(argv[i + 1], L"%lu:%llu", &id, &created) == 2) return {id, created};
    }
    return {};
}

// Prism and MultiMC run the pre-launch command before they download the game, which can take many minutes.
inline bool shouldKeepWaiting(long long elapsedMs, const Launcher& launcher) {
    if (elapsedMs <= WAIT_MS) return true;
    return elapsedMs <= MAX_WAIT_MS && launcher.id != 0 && ProcessTree::isRunning(launcher.id, launcher.created);
}

// Lets a new launch or the installer stop a watcher that still waits for an earlier launch of the same
// instance, so that the game is not injected twice and the installed EXE can be replaced.
class Turn {
    HANDLE mapping_ = nullptr;
    LONG* newest_ = nullptr;

public:
    explicit Turn(const std::wstring& instance) {
        const auto name = L"Local\\EasyInjectWatcher-" + std::to_wstring(std::hash<std::wstring>{}(instance));
        mapping_ = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, sizeof(LONG), name.c_str());
        if (mapping_) newest_ = static_cast<LONG*>(MapViewOfFile(mapping_, FILE_MAP_WRITE, 0, 0, sizeof(LONG)));
        if (newest_) InterlockedExchange(newest_, static_cast<LONG>(GetCurrentProcessId()));
    }
    ~Turn() {
        if (newest_) UnmapViewOfFile(newest_);
        if (mapping_) CloseHandle(mapping_);
    }
    Turn(const Turn&) = delete;
    Turn& operator=(const Turn&) = delete;
    bool isOver() const {
        return newest_ && InterlockedCompareExchange(newest_, 0, 0) != static_cast<LONG>(GetCurrentProcessId());
    }
};

// Windows refuses to move a folder while a process has its current directory or an open file in it. A running EXE
// in the folder does not stop that.
inline void releaseInstanceFolder() {
    wchar_t folder[MAX_PATH];
    const UINT length = GetSystemDirectoryW(folder, MAX_PATH);
    if (length > 0 && length < MAX_PATH) SetCurrentDirectoryW(folder);
    // The inherited log only repeats injector.log.
    FILE* stream = nullptr;
    freopen_s(&stream, "NUL", "w", stdout);
    freopen_s(&stream, "NUL", "w", stderr);
}

// Starts the watcher with its log as the only inherited handle. Launchers such
// as ATLauncher read the pre-launch command's output until the pipe closes, so
// a watcher holding that pipe would stop the game from starting.
inline bool spawn(std::wstring command, const std::filesystem::path& workingDir, const std::filesystem::path& stdioLog) {
    SECURITY_ATTRIBUTES inheritable{sizeof(inheritable), nullptr, TRUE};
    HANDLE log = CreateFileW(stdioLog.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             &inheritable, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(STARTUPINFOW);
    DWORD flags = CREATE_NO_WINDOW;
    BOOL inherit = FALSE;
    std::vector<unsigned char> attributes;
    if (log != INVALID_HANDLE_VALUE) {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        attributes.resize(size);
        auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());
        if (size && InitializeProcThreadAttributeList(list, 1, 0, &size)) {
            startup.lpAttributeList = list;
            if (UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &log, sizeof(log), nullptr, nullptr)) {
                startup.StartupInfo.cb = sizeof(startup);
                startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                startup.StartupInfo.hStdOutput = log;
                startup.StartupInfo.hStdError = log;
                flags |= EXTENDED_STARTUPINFO_PRESENT;
                inherit = TRUE;
            }
        }
    }

    PROCESS_INFORMATION process{};
    const BOOL created = CreateProcessW(nullptr, command.data(), nullptr, nullptr, inherit, flags, nullptr,
                                        workingDir.c_str(), &startup.StartupInfo, &process);
    if (startup.lpAttributeList) DeleteProcThreadAttributeList(startup.lpAttributeList);
    if (log != INVALID_HANDLE_VALUE) CloseHandle(log);
    if (!created) return false;
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    return true;
}
}
