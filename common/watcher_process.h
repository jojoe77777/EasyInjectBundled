#pragma once
#include <windows.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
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
constexpr const wchar_t* STARTED_ARG = L"--started";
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

// When this pre-launch command started, as an argument for the watcher. The game always starts later.
inline std::wstring startedArgument() {
    const auto created = ProcessTree::creationTime(GetCurrentProcessId());
    return created ? L" " + std::wstring(STARTED_ARG) + L" " + std::to_wstring(*created) : std::wstring();
}

// 0 if the value is missing or unreadable.
inline ULONGLONG parseStarted(int argc, wchar_t* argv[]) {
    for (int i = 1; i + 1 < argc; ++i) {
        if (_wcsicmp(argv[i], STARTED_ARG) != 0) continue;
        const std::wstring value = argv[i + 1];
        const bool isNumber = !value.empty() && value.size() < 20 && value.find_first_not_of(L"0123456789") == value.npos;
        const ULONGLONG started = isNumber ? std::wcstoull(value.c_str(), nullptr, 10) : 0;
        return started <= ProcessTree::now() ? started : 0; // Every game would look older than a time in the future.
    }
    return 0;
}

// The tolerance is for a clock that was corrected in between. After a larger correction the pre-launch command
// seems to start in the future, and then the times say nothing.
inline bool isFromEarlierLaunch(ULONGLONG created, ULONGLONG started, ULONGLONG now = ProcessTree::now()) {
    return started <= now && created + 2 * 10000000ull < started;
}

// The game usually starts soon, and then an early injection counts. A download can take many minutes.
inline DWORD pollInterval(long long elapsedMs) { return elapsedMs <= WAIT_MS ? 100 : 500; }

// Keeps the log of the previous launch, which is often the one that a player wants to report.
inline void keepPreviousLog(const std::filesystem::path& log) {
    std::error_code error;
    const auto size = std::filesystem::file_size(log, error);
    if (error || size == 0) return;
    // The JAR of version 1.5.2 and earlier logged the game's command line, which can hold the account's access token.
    std::ifstream file(log, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    if (file && text.find("Target command line:") == std::string::npos) CopyFileW(log.c_str(), (log.wstring() + L".old").c_str(), FALSE);
}

// Prism and MultiMC run the pre-launch command before they download the game, which can take many minutes.
inline bool shouldKeepWaiting(long long elapsedMs, const Launcher& launcher) {
    if (elapsedMs <= WAIT_MS) return true;
    return elapsedMs <= MAX_WAIT_MS && launcher.id != 0 && ProcessTree::isRunning(launcher.id, launcher.created);
}

// The name that the JAR and the EXE share: a 64-bit FNV-1a hash of "<product>|<instance folder>" in UTF-16LE.
// WatcherTurn.java builds the same name, so only A-Z are turned to lower case.
inline std::wstring turnName(const std::wstring& product, const std::filesystem::path& instanceRoot) {
    auto folder = instanceRoot.lexically_normal().wstring();
    while (!folder.empty() && folder.back() == L'\\') folder.pop_back();
    uint64_t hash = 14695981039346656037ull;
    for (wchar_t c : product + L"|" + folder) {
        if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
        for (const int byte : {c & 0xff, c >> 8}) {
            hash ^= static_cast<uint64_t>(byte);
            hash *= 1099511628211ull;
        }
    }
    wchar_t name[64];
    swprintf_s(name, L"Local\\EasyInjectWatcher2-%016llx", static_cast<unsigned long long>(hash));
    return name;
}

// Lets a new launch or the installer stop a watcher that still waits for an earlier launch of the same
// instance, so that the game is not injected twice and the installed EXE can be replaced.
class Turn {
    struct Newest {
        HANDLE mapping = nullptr;
        LONG* id = nullptr;
    };
    Newest newest_[3];

public:
    Turn(const std::wstring& instance, const std::filesystem::path& instanceRoot) {
        // Watchers of older versions only know the first name.
        // Java 24 and later give the JAR its folder with links resolved.
        const auto resolved = resolveLinks(instanceRoot);
        const auto product = instance.substr(0, instance.find(L'|'));
        const std::wstring names[] = {L"Local\\EasyInjectWatcher-" + std::to_wstring(std::hash<std::wstring>{}(instance)),
                                      turnName(product, instanceRoot), turnName(product, resolved.empty() ? instanceRoot : resolved)};
        for (int i = 0; i < 3; ++i) {
            auto& newest = newest_[i];
            newest.mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, sizeof(LONG), names[i].c_str());
            if (newest.mapping) newest.id = static_cast<LONG*>(MapViewOfFile(newest.mapping, FILE_MAP_WRITE, 0, 0, sizeof(LONG)));
            if (newest.id) InterlockedExchange(newest.id, static_cast<LONG>(GetCurrentProcessId()));
        }
    }
    ~Turn() {
        for (const auto& newest : newest_) {
            if (newest.id) UnmapViewOfFile(newest.id);
            if (newest.mapping) CloseHandle(newest.mapping);
        }
    }
    Turn(const Turn&) = delete;
    Turn& operator=(const Turn&) = delete;
    bool isOver() const {
        return std::any_of(std::begin(newest_), std::end(newest_), [](const Newest& newest) {
            return newest.id && InterlockedCompareExchange(newest.id, 0, 0) != static_cast<LONG>(GetCurrentProcessId());
        });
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
