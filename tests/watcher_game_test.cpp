// Runs the real watcher against stand-ins for java.exe: copies of this program that only wait. The bundled DLLs are
// copies of two system DLLs.
#define wmain installerEntryForTest
#define wWinMain installerWindowsEntryForTest
#if defined(TEST_LITE_INSTALLER)
#include "../exe-lite/src/main.cpp"
#else
#include "../exe/src/main.cpp"
#endif
#undef wmain
#undef wWinMain

// The processes in it end with the program that created it.
static HANDLE createJob() {
    HANDLE created = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(created, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
    return created;
}
static const std::wstring GAME = L"--sleep-test net.minecraft.client.main.Main";
static HANDLE job = nullptr;

static void require(bool value, const char *message) {
    if (!value)
        throw std::runtime_error(message);
}
static std::string contents(const fs::path &file) {
    std::ifstream in(file, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), {});
}
template <class F> static bool waitFor(F condition, int milliseconds = 10000) {
    for (const auto end = GetTickCount64() + milliseconds; GetTickCount64() < end; Sleep(25))
        if (condition())
            return true;
    return condition();
}

// The DLLs stay in use for a moment after a game has exited.
static void removeDlls() {
    require(waitFor([] {
                std::error_code error;
                fs::remove_all(getPreferredPersistentDllDir(), error);
                return !fs::exists(getPreferredPersistentDllDir(), error);
            }), "remove the DLLs");
}

struct Process {
    HANDLE handle = nullptr;
    DWORD id = 0;
    Process(const fs::path &exe, const std::wstring &arguments, const fs::path &folder) {
        std::wstring command = L"\"" + exe.wstring() + L"\" " + arguments;
        STARTUPINFOW startup{sizeof(startup)};
        PROCESS_INFORMATION process{};
        require(CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr,
                               folder.c_str(), &startup, &process), "start a process");
        AssignProcessToJobObject(job, process.hProcess);
        ResumeThread(process.hThread);
        CloseHandle(process.hThread);
        handle = process.hProcess;
        id = process.dwProcessId;
    }
    ~Process() {
        stop();
        CloseHandle(handle);
    }
    Process(const Process &) = delete;
    Process &operator=(const Process &) = delete;
    void stop() {
        TerminateProcess(handle, 0);
        WaitForSingleObject(handle, 10000);
    }
    bool hasPayload() const { return DllInjector::findRemoteModule(handle, L"Toolscreen.dll") != 0; }
    DWORD exitCode(int milliseconds) const {
        DWORD code = STILL_ACTIVE;
        if (WaitForSingleObject(handle, milliseconds) == WAIT_OBJECT_0)
            GetExitCodeProcess(handle, &code);
        return code;
    }
};

struct Instance {
    fs::path root, game, exe, java, log;
    explicit Instance(const fs::path &folder)
        : root(folder), game(folder / L".minecraft"), exe(folder / getStableExeFileName()), java(folder / L"java" / L"java.exe"),
          log(folder / LOG_FILE_NAME) {
        fs::create_directories(game);
        fs::create_directories(java.parent_path());
        ConfigFile::write(root / L"instance.cfg", "");
        fs::copy_file(getExePath(), java);
        fs::copy_file(getExePath(), exe);
        addPayload();
    }
    void addPayload() const {
        wchar_t system[MAX_PATH];
        GetSystemDirectoryW(system, MAX_PATH);
        const std::string arch = DllInjector::currentProcessMachine() == IMAGE_FILE_MACHINE_ARM64 ? "arm64" : "x64";
        const std::pair<int, std::string> resources[] = {
            {BRANDING_RESOURCE_ID, "brand.name=" + g_projectName + "\n"},
            {DLL_INDEX_RESOURCE_ID, "1001|liblogger_" + arch + ".dll\n1002|Toolscreen_" + arch + ".dll\n1003|layer.json\n"},
            {1001, contents(fs::path(system) / L"version.dll")},
            {1002, contents(fs::path(system) / L"winmm.dll")},
            {1003, "{}"}};
        // A virus scanner can hold the new EXE for a moment.
        require(waitFor([&] {
                    HANDLE update = BeginUpdateResourceW(exe.c_str(), FALSE);
                    bool ok = update != nullptr;
                    for (const auto &[id, data] : resources)
                        ok = ok && UpdateResourceW(update, RT_RCDATA, MAKEINTRESOURCEW(id), 0, const_cast<char *>(data.data()),
                                                   static_cast<DWORD>(data.size()));
                    return update && EndUpdateResourceW(update, !ok) && ok;
                }), "add the payload to the EXE");
    }
    bool logged(const std::string &text) const { return contents(log).find(text) != std::string::npos; }
    bool waitForLog(const std::string &text) const {
        return waitFor([&] { return logged(text); });
    }
    std::string skipped(const Process &process) const { return "Skipped PID " + std::to_string(process.id) + ": "; }
};

static void testOlderAndRestartedGame(const fs::path &root) {
    const Instance instance(root / L"restart");
    fs::create_directories(root / L"other");
    Process older(instance.java, GAME, instance.game);
    Sleep(2500);
    Process watcher(instance.exe, L"--watcher --started " + std::to_wstring(ProcessTree::now()), instance.game);
    require(instance.waitForLog(instance.skipped(older) + "an older game"), "an older game is not the one that was launched");
    Process other(instance.java, GAME, root / L"other");
    Process helper(instance.java, L"--sleep-test some.Helper --accessToken secret", instance.game);
    require(instance.waitForLog(instance.skipped(other) + "it runs in another folder"), "log a game in another folder");
    require(instance.waitForLog(instance.skipped(helper) + "its main class"), "log a java process without a game");
    helper.stop();
    Process game(instance.java, GAME, instance.game);
    require(instance.waitForLog("Injection complete: 2/2") && game.hasPayload(), "inject the launched game");
    require(!older.hasPayload() && !other.hasPayload(), "leave other games alone");
    require(instance.logged("ms ago"), "log the age of the game");

    // lwjgl3ify: a stub waits until the first game has exited, then it starts the second one.
    Process stub(instance.java, L"--sleep-test stub C:\\lwjgl3ify-relaunch-1.arg", instance.game);
    Process driver(instance.java, 
                   L"-XX:HeapDumpPath=MojangTricksIntelDriversForPerformance_x some.Helper net.minecraft.client.main.Main --accessToken --sleep-test", instance.game);
    require(instance.waitForLog(instance.skipped(stub) + "its main class"), "the relauncher itself is not the game");
    require(instance.waitForLog(instance.skipped(driver) + "its main class"), "a helper with the game's arguments is not the game");
    game.stop();
    driver.stop();
    Sleep(1200);
    Process restarted(instance.java, L"--sleep-test \"@C:\\Temp folder\\lwjgl3ify-relaunch-1.arg\"", instance.game);
    require(watcher.exitCode(10000) == 0 && restarted.hasPayload(), "inject a restarted game");
    require(!stub.hasPayload() && !driver.hasPayload() && !older.hasPayload(), "only the restarted game is injected");

    const auto text = contents(instance.log);
    const auto first = text.find(instance.skipped(older));
    require(text.find(instance.skipped(older), first + 1) == std::string::npos, "each reason is logged once");
    require(text.find("secret") == std::string::npos && text.find("some.Helper") == std::string::npos, "no command line is logged");
}

// The children exist before the watcher does. Nothing restarts, so the watcher ends with the game.
static void testGameWithHelpers(const fs::path &root) {
    const Instance instance(root / L"helpers");
    const auto started = std::to_wstring(ProcessTree::now());
    Process game(instance.java, L"--with-helpers net.minecraft.client.main.Main", instance.game);
    require(waitFor([&] { return fs::exists(instance.game / L"helpers started"); }), "start the helpers");
    Process watcher(instance.exe, L"--watcher --started " + started, instance.game);
    require(instance.waitForLog("Injection complete: 2/2") && game.hasPayload(), "a helper does not hide the game");
    require(watcher.exitCode(1500) == STILL_ACTIVE, "the watcher looks for a restarted game");
    game.stop();
    require(watcher.exitCode(5000) == 0, "the watcher ends with the game");
}

static void testParentOfTheGame(const fs::path &root) {
    const Instance instance(root / L"parent");
    Process parent(instance.java, L"--with-game net.minecraft.client.main.Main", instance.game);
    require(waitFor([&] { return fs::exists(instance.game / L"game started"); }), "start the child game");
    Process watcher(instance.exe, L"--watcher", instance.game);
    require(instance.waitForLog("Injection complete: 2/2"), "find the child");
    require(!parent.hasPayload() && instance.logged(instance.skipped(parent) + "it started the game in another process"),
            "the process that started the game is not the game");
}

static void testFilesChangedDuringTheWait(const fs::path &root) {
    const Instance instance(root / L"changed");
    const auto dll = getPreferredPersistentDllDir() / L"Toolscreen.dll";
    removeDlls();
    Process watcher(instance.exe, L"--watcher", instance.game);
    require(instance.waitForLog("Poll #1"), "start the watcher");
    const auto original = contents(dll);
    require(!original.empty(), "the files are written before the game starts");
    ConfigFile::write(dll, "another version");
    Process game(instance.java, GAME, instance.game);
    require(instance.waitForLog("Injection complete: 2/2") && contents(dll) == original && game.hasPayload(),
            "the files are checked again before the injection");
}

// The game creates its Vulkan device about a second after its start, so the logger must not hold up Toolscreen.
static void testLockedLogger(const fs::path &root) {
    const Instance instance(root / L"locked");
    const Process game(instance.java, GAME, instance.game);
    g_logFilePath = instance.log;
    const auto logger = root / L"liblogger_x64.dll";
    fs::copy_file(getExePath(), logger);
    HANDLE lock = CreateFileW(logger.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    require(lock != INVALID_HANDLE_VALUE, "lock the logger");
    const auto start = GetTickCount64();
    const auto result = loadIntoGame(game.id, logger, 300);
    const auto elapsed = GetTickCount64() - start;
    CloseHandle(lock);
    closeLogging();
    require(!result.success && elapsed < 1500, "a locked logger holds up the other DLLs");
}

// A process that has just been created can have a folder but no command line yet.
static void testUnreadableCommandLine(const fs::path &root) {
    const Instance instance(root / L"unreadable");
    Process game(instance.java, GAME, instance.game);
    ULONG_PTR parameters = 0;
    Sleep(500); // Windows moves the parameters while a process starts.
    require(DllInjector::readRemote(game.handle, ProcessUtils::getPebInfo(game.handle).pebAddr + 0x20, parameters),
            "read the process parameters");
    auto *length = reinterpret_cast<USHORT *>(parameters + 0x70);
    USHORT original = 0, none = 0;
    require(DllInjector::readRemote(game.handle, parameters + 0x70, original) &&
                WriteProcessMemory(game.handle, length, &none, sizeof(none), nullptr), "hide the command line");
    Process watcher(instance.exe, L"--watcher", instance.game);
    require(instance.waitForLog(instance.skipped(game) + "it cannot be read yet"), "log an unreadable process");
    Sleep(500);
    WriteProcessMemory(game.handle, length, &original, sizeof(original), nullptr);
    require(instance.waitForLog("Injection complete: 2/2") && game.hasPayload(), "a process is checked again until it can be read");
    const auto text = contents(instance.log), line = instance.skipped(game);
    require(text.find(line, text.find(line) + 1) == std::string::npos, "an unreadable process is logged once");
}

static void test32BitJava(const fs::path &root) {
    wchar_t system[MAX_PATH];
    require(GetSystemWow64DirectoryW(system, MAX_PATH) != 0, "find the 32-bit system folder");
    const Instance instance(root / L"32 bit");
    const auto java = instance.root / L"java32" / L"java.exe";
    fs::create_directories(java.parent_path());
    fs::copy_file(fs::path(system) / L"cmd.exe", java);
    Process watcher(instance.exe, L"--watcher", instance.game);
    Process game(java, L"/d /c ping -n 30 127.0.0.1 >nul & rem net.minecraft.client.main.Main", instance.game);
    require(instance.waitForLog(instance.skipped(game) + "this game runs on 32-bit Java"), "log a game on 32-bit Java");
}

static void testMissingDll(const fs::path &root) {
    const Instance instance(root / L"missing");
    const auto dlls = getPreferredPersistentDllDir();
    removeDlls();
    fs::create_directories(dlls / L"Toolscreen.dll"); // A folder in place of the file cannot be replaced.
    Process watcher(instance.exe, L"--watcher", instance.game);
    require(instance.waitForLog("Poll #1"), "start the watcher");
    fs::path buildFolder;
    for (const auto &entry : fs::directory_iterator(dlls))
        if (entry.path().filename().wstring().size() == 16)
            buildFolder = entry.path();
    require(!buildFolder.empty(), "the files are written to the folder of this build");
    fs::remove(buildFolder / L"Toolscreen.dll");
    fs::create_directories(buildFolder / L"Toolscreen.dll");
    Process game(instance.java, GAME, instance.game);
    require(watcher.exitCode(10000) == 1, "a missing DLL is a failure");
    require(instance.logged("Injection complete: 1/2") && instance.logged("Failed: Toolscreen.dll - it could not be extracted") &&
                instance.logged("Failed to extract Toolscreen.dll: Windows error "), "the log names the missing DLL and the reason");
    game.stop();
    removeDlls();
}

// A JAR watcher only knows the shared name.
static void testJarTakesOver(const fs::path &root) {
    const Instance instance(root / L"Jar Takes Over");
    Process watcher(instance.exe, L"--watcher", instance.game);
    require(instance.waitForLog("Poll #1"), "start the watcher");
    HANDLE mapping = OpenFileMappingW(FILE_MAP_WRITE, FALSE, WatcherProcess::turnName(toWide(g_projectName), instance.root).c_str());
    auto *newest = mapping ? static_cast<LONG *>(MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, sizeof(LONG))) : nullptr;
    require(newest && *newest == static_cast<LONG>(watcher.id), "the watcher announces itself under the shared name");
    *newest = static_cast<LONG>(watcher.id + 4);
    UnmapViewOfFile(newest);
    CloseHandle(mapping);
    require(watcher.exitCode(5000) == 1 && instance.logged("Stopped by a newer launch"), "the watcher stops for a newer one of the JAR");
}

// The pre-launch step keeps one older log and tells the watcher when it started.
static void testPreLaunch(const fs::path &root) {
    const Instance instance(root / L"prelaunch");
    const auto old = instance.log.wstring() + L".old";
    ConfigFile::write(instance.log, "first launch");
    {
        Process older(instance.java, GAME, instance.game);
        Sleep(2500);
        Process launch(instance.exe, L"--prelaunch", instance.game);
        require(launch.exitCode(15000) == 0 && contents(old) == "first launch", "the log of the previous launch is kept");
        require(instance.waitForLog(instance.skipped(older) + "an older game"), "the pre-launch step passes on its start time");
        Process game(instance.java, GAME, instance.game);
        require(instance.waitForLog("Injection complete: 2/2") && game.hasPayload() && !older.hasPayload(), "inject the launched game");
    }
    require(waitFor([&] {
        const auto processes = ProcessTree::snapshot();
        return std::none_of(processes.begin(), processes.end(), [](const auto &process) { return process.exeName == getStableExeFileName(); });
    }), "the watcher ends with the game");
    ConfigFile::write(instance.log, "");
    WatcherProcess::keepPreviousLog(instance.log);
    require(contents(old) == "first launch", "an empty log does not replace the older one");
    ConfigFile::write(instance.log, "Target command line: java --accessToken x");
    WatcherProcess::keepPreviousLog(instance.log);
    require(contents(old) == "first launch", "a log with the game's command line is not kept");
}

int main() {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    int argc = 0;
    auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    const bool withGame = hasArg(argc, argv, L"--with-game");
    if (withGame || hasArg(argc, argv, L"--with-helpers")) {
        job = createJob();
        for (std::wstring command : {L"\"" + getExePath().wstring() + L"\" --sleep-test " + (withGame ? L"net.minecraft.client.main.Main" : L"some.Helper net.minecraft.client.main.Main --accessToken"),
                                     std::wstring(L"ping.exe -n 30 127.0.0.1")}) {
            STARTUPINFOW startup{sizeof(startup)};
            PROCESS_INFORMATION process{};
            CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
            AssignProcessToJobObject(job, process.hProcess);
        }
        std::ofstream(withGame ? L"game started" : L"helpers started") << "x";
        Sleep(30000);
        return 0;
    }
    if (hasArg(argc, argv, L"--sleep-test")) {
        Sleep(30000);
        return 0;
    }
    if (hasArg(argc, argv, WATCHER_ARG) || hasArg(argc, argv, PRELAUNCH_ARG))
        return installerEntryForTest(argc, argv);
    LocalFree(argv);

    g_projectName = "EasyInject-watcher-test-" + std::to_string(GetCurrentProcessId());
    const auto profileFolder = getPreferredPersistentDllDir().parent_path();
    const auto root = fs::temp_directory_path() / (L"EasyInject watcher \u914d " + std::to_wstring(GetCurrentProcessId()));
    job = createJob();
    int status = 0;
    const std::pair<const char *, void (*)(const fs::path &)> tests[] = {
        {"older and restarted game", testOlderAndRestartedGame}, {"game with helpers", testGameWithHelpers},
        {"parent of the game", testParentOfTheGame}, {"files changed during the wait", testFilesChangedDuringTheWait},
        {"locked logger", testLockedLogger}, {"unreadable command line", testUnreadableCommandLine},
        {"32-bit Java", test32BitJava}, {"missing DLL", testMissingDll}, {"JAR takes over", testJarTakesOver}, {"pre-launch step", testPreLaunch}};
    for (const auto &[name, test] : tests) {
        try {
            test(root);
            std::cout << "PASS: " << name << "\n";
        } catch (const std::exception &error) {
            std::cerr << "FAIL: " << name << ": " << error.what() << "\n";
            status = 1;
        }
    }
    TerminateJobObject(job, 0);
    CloseHandle(job);
    waitFor([&] {
        std::error_code ignored;
        fs::remove_all(root, ignored);
        fs::remove_all(profileFolder, ignored);
        return !fs::exists(root, ignored) && !fs::exists(profileFolder, ignored);
    });
    return status;
}
