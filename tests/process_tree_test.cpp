#define NOMINMAX
#include "../common/watcher_process.h"
#include <shellapi.h>
#include <iostream>
#include <map>
#include <stdexcept>

using ProcessTree::Process;

static void require(bool pass, const char* message) { if (!pass) throw std::runtime_error(message); }

static void testReusedIds() {
    const DWORD game = 2348, orphan = 11036, service = 700, child = 9000;
    const std::map<DWORD, ULONGLONG> times{{game, 1000}, {orphan, 10}, {child, 1000}};
    const auto timeOf = [&](DWORD id) -> std::optional<ULONGLONG> {
        const auto found = times.find(id);
        return found == times.end() ? std::nullopt : std::optional<ULONGLONG>(found->second);
    };
    std::vector<Process> processes{{game, 1, L"javaw.exe"}, {orphan, game, L"Discord.exe"}, {service, game, L"service.exe"}};
    require(!ProcessTree::hasChild(processes, game, timeOf), "an older or unreadable process counted as the game's child");
    processes.push_back({child, game, L"javaw.exe"});
    require(ProcessTree::hasChild(processes, game, timeOf), "a child started in the same clock tick was missed");
    require(!ProcessTree::hasChild(processes, orphan, timeOf), "a process without children reported one");
    require(!ProcessTree::hasChild({{game, 1, L"java.exe"}, {child, game, L"conhost.exe"}}, game, timeOf),
            "the console host of java.exe counted as the game's child");
    require(ProcessTree::isChildOf(child, 1, timeOf), "a child was rejected because its parent could not be read");
}

static void testRealProcesses() {
    wchar_t command[] = L"cmd.exe /c exit";
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION child{};
    require(CreateProcessW(nullptr, command, nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr,
                           &startup, &child), "CreateProcessW failed");
    const DWORD self = GetCurrentProcessId();
    const auto processes = ProcessTree::snapshot();
    const bool found = ProcessTree::hasChild(processes, self);
    const bool forward = ProcessTree::isChildOf(child.dwProcessId, self);
    const bool backward = ProcessTree::isChildOf(self, child.dwProcessId);
    const auto created = ProcessTree::creationTime(child.dwProcessId).value_or(0);
    const WatcherProcess::Launcher launcher{child.dwProcessId, created};
    const bool running = ProcessTree::isRunning(child.dwProcessId, created);
    const bool reused = ProcessTree::isRunning(child.dwProcessId, created - 1);
    const bool waits = WatcherProcess::shouldKeepWaiting(WatcherProcess::WAIT_MS + 1, launcher);
    const bool waitsForever = WatcherProcess::shouldKeepWaiting(WatcherProcess::MAX_WAIT_MS + 1, launcher);
    TerminateProcess(child.hProcess, 0);
    WaitForSingleObject(child.hProcess, INFINITE);
    // The open handle keeps the ID readable after the process has exited.
    const bool runsAfterExit = ProcessTree::isRunning(child.dwProcessId, created);
    const bool waitsAfterExit = WatcherProcess::shouldKeepWaiting(WatcherProcess::WAIT_MS + 1, launcher);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    require(found && forward, "a real child process was not recognised");
    require(!backward, "a parent was reported as its child's child");
    require(running && !reused && !runsAfterExit, "a running process was confused with an exited or different one");
    require(waits && !waitsAfterExit, "the watcher did not wait exactly as long as the launcher runs");
    require(!waitsForever, "the watcher has no upper time limit");
    require(WatcherProcess::shouldKeepWaiting(WatcherProcess::WAIT_MS, {}) &&
                !WatcherProcess::shouldKeepWaiting(WatcherProcess::WAIT_MS + 1, {}),
            "the time limit without a known launcher changed");
}

static void testLauncherArgument() {
    const auto argument = L"watcher.exe --watcher" + WatcherProcess::launcherArgument();
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(argument.c_str(), &argc);
    const auto launcher = WatcherProcess::parseLauncher(argc, argv);
    LocalFree(argv);
    require(launcher.id != 0 && ProcessTree::isRunning(launcher.id, launcher.created), "the parent process was not passed on");
    wchar_t name[] = L"watcher.exe", bare[] = L"--launcher", broken[] = L"abc";
    wchar_t* incomplete[] = {name, bare, broken};
    require(WatcherProcess::parseLauncher(3, incomplete).id == 0 && WatcherProcess::parseLauncher(2, incomplete).id == 0,
            "a broken launcher argument was accepted");
}

static void testTurn() {
    const std::wstring instance = L"turn test " + std::to_wstring(GetCurrentProcessId());
    const WatcherProcess::Turn turn(instance);
    require(!turn.isOver(), "a new watcher stopped itself");
    const auto name = L"Local\\EasyInjectWatcher-" + std::to_wstring(std::hash<std::wstring>{}(instance));
    HANDLE mapping = OpenFileMappingW(FILE_MAP_WRITE, FALSE, name.c_str());
    auto* newest = mapping ? static_cast<LONG*>(MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(LONG))) : nullptr;
    require(newest != nullptr, "the shared watcher ID is missing");
    *newest = static_cast<LONG>(GetCurrentProcessId() + 4);
    require(turn.isOver(), "an older watcher did not notice the newer one");
    UnmapViewOfFile(newest);
    CloseHandle(mapping);
}

int main() {
    try {
        testReusedIds();
        testRealProcesses();
        testLauncherArgument();
        testTurn();
    } catch (const std::exception& error) {
        std::cerr << error.what() << "\n";
        return 1;
    }
    std::cout << "process tree tests passed\n";
    return 0;
}
