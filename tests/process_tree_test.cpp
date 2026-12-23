#define NOMINMAX
#include "../common/process_capture.h"
#include "../common/watcher_process.h"
#include <shellapi.h>
#include <iostream>
#include <map>
#include <stdexcept>

using ProcessTree::Process;

static void require(bool pass, const char* message) { if (!pass) throw std::runtime_error(message); }

static void testGameChildren() {
    const DWORD game = 2348, orphan = 11036, service = 700, child = 9000;
    const std::map<DWORD, ULONGLONG> times{{game, 1000}, {orphan, 10}, {child, 1000}};
    const auto timeOf = [&](DWORD id) -> std::optional<ULONGLONG> {
        const auto found = times.find(id);
        return found == times.end() ? std::nullopt : std::optional<ULONGLONG>(found->second);
    };
    const auto isGame = [](DWORD) { return true; };
    std::vector<Process> processes{{game, 1, L"javaw.exe"}, {orphan, game, L"java.exe"}, {service, game, L"java.exe"}};
    require(!ProcessTree::findGameChild(processes, game, isGame, timeOf), "an older or unreadable process counted as the game's child");
    processes.push_back({child, game, L"JAVAW.EXE"});
    require(ProcessTree::findGameChild(processes, game, isGame, timeOf) == child, "a child started in the same clock tick was missed");
    require(!ProcessTree::findGameChild(processes, orphan, isGame, timeOf), "a process without children reported one");
    require(!ProcessTree::findGameChild(processes, game, [](DWORD) { return false; }, timeOf), "a java helper counted as the game");
    for (const auto* helper : {L"conhost.exe", L"ping.exe"})
        require(!ProcessTree::findGameChild({{game, 1, L"java.exe"}, {child, game, helper}}, game, isGame, timeOf),
                "a program other than java counted as the game");
    require(ProcessTree::isChildOf(child, 1, timeOf), "a child was rejected because its parent could not be read");
}

static void testRealProcesses() {
    wchar_t command[] = L"cmd.exe /c exit";
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION child{};
    require(CreateProcessW(nullptr, command, nullptr, nullptr, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr,
                           &startup, &child), "CreateProcessW failed");
    const DWORD self = GetCurrentProcessId();
    auto processes = ProcessTree::snapshot();
    for (auto& process : processes)
        if (process.id == child.dwProcessId) process.exeName = L"java.exe";
    const bool found = ProcessTree::findGameChild(processes, self, [](DWORD) { return true; }, ProcessTree::creationTime) == child.dwProcessId;
    const auto ids = ProcessTree::ids();
    const bool listed = std::find(ids.begin(), ids.end(), child.dwProcessId) != ids.end();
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
    require(listed, "a new process is not in the list of IDs");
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

static void testStartedArgument() {
    const auto parse = [](const std::wstring& arguments) {
        int argc = 0;
        wchar_t** argv = CommandLineToArgvW((L"watcher.exe --watcher" + arguments).c_str(), &argc);
        const auto started = WatcherProcess::parseStarted(argc, argv);
        LocalFree(argv);
        return started;
    };
    const auto created = ProcessTree::creationTime(GetCurrentProcessId()).value_or(0);
    require(created != 0 && parse(L" --launcher 1:2" + WatcherProcess::startedArgument()) == created, "the start time was not passed on");
    for (const auto* broken : {L"", L" --started", L" --started abc", L" --started -5", L" --started 12x", L" --started \"\"",
                               L" --started 999999999999999999999999", L" --started 9999999999999999999"})
        require(parse(broken) == 0, "a missing, unreadable or future start time was used");
    const ULONGLONG second = 10000000;
    require(WatcherProcess::isFromEarlierLaunch(created - 2 * second - 1, created), "an older game was accepted");
    require(!WatcherProcess::isFromEarlierLaunch(created - 2 * second, created) && !WatcherProcess::isFromEarlierLaunch(created + second, created),
            "the launched game was taken for an older one");
    require(!WatcherProcess::isFromEarlierLaunch(created, 0), "without a start time a game was skipped");
    require(!WatcherProcess::isFromEarlierLaunch(created - 60 * second, created, created - 59 * second),
            "a game was skipped because the clock was set back");
    require(WatcherProcess::pollInterval(0) == 100 && WatcherProcess::pollInterval(WatcherProcess::WAIT_MS) == 100 &&
                WatcherProcess::pollInterval(WatcherProcess::WAIT_MS + 1) == 500, "the poll interval changed");
}

static void testTurn() {
    // WatcherTurnTest.java expects the same name for this folder.
    for (const auto* folder : {L"C:\\Games\\Prism\\instances\\Test", L"c:\\games\\PRISM\\instances\\test\\", L"C:/Games/Prism/instances/Test"})
        require(WatcherProcess::turnName(L"Toolscreen", folder) == L"Local\\EasyInjectWatcher2-148fc3cce76b3278", "the JAR uses another name");
    require(WatcherProcess::turnName(L"Other", L"C:\\Test") != WatcherProcess::turnName(L"Toolscreen", L"C:\\Test"), "two products share one name");
    require(WatcherProcess::turnName(L"Toolscreen", L"C:\\\u00c4") != WatcherProcess::turnName(L"Toolscreen", L"C:\\\u00e4"), "only A-Z have two forms");

    const std::wstring instance = L"turn test " + std::to_wstring(GetCurrentProcessId());
    const auto folder = L"C:\\" + instance;
    // Older versions only write the first name, the JAR only the second.
    for (const auto& name : {L"Local\\EasyInjectWatcher-" + std::to_wstring(std::hash<std::wstring>{}(instance)), WatcherProcess::turnName(instance, folder)}) {
        const WatcherProcess::Turn turn(instance, folder);
        require(!turn.isOver(), "a new watcher stopped itself");
        HANDLE mapping = OpenFileMappingW(FILE_MAP_WRITE, FALSE, name.c_str());
        auto* newest = mapping ? static_cast<LONG*>(MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(LONG))) : nullptr;
        require(newest != nullptr, "the shared watcher ID is missing");
        *newest = static_cast<LONG>(GetCurrentProcessId() + 4);
        require(turn.isOver(), "an older watcher did not notice the newer one");
        UnmapViewOfFile(newest);
        CloseHandle(mapping);
    }

    // The path of the JAR can have links resolved when that of the EXE has not.
    namespace fs = std::filesystem;
    const auto real = fs::temp_directory_path() / instance, link = fs::path(real.wstring() + L" link");
    fs::create_directories(real);
    require(ProcessCapture::run(L"cmd.exe /D /S /C \"mklink /J \"" + link.wstring() + L"\" \"" + real.wstring() + L"\"\"").exitCode == 0,
            "create a junction");
    const WatcherProcess::Turn turn(instance, link);
    HANDLE mapping = OpenFileMappingW(FILE_MAP_READ, FALSE, WatcherProcess::turnName(instance, WatcherProcess::resolveLinks(real)).c_str());
    if (mapping) CloseHandle(mapping);
    std::error_code ignored;
    fs::remove(link, ignored);
    fs::remove(real, ignored);
    require(mapping && !turn.isOver(), "a watcher in a junction is not announced under the real folder");
}

int main() {
    try {
        testGameChildren();
        testRealProcesses();
        testLauncherArgument();
        testStartedArgument();
        testTurn();
    } catch (const std::exception& error) {
        std::cerr << error.what() << "\n";
        return 1;
    }
    std::cout << "process tree tests passed\n";
    return 0;
}
