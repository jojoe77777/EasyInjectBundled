// Exercise the real native frontends and prelaunch.txt execution.
#define wmain installerEntryForTest
#define wWinMain installerWindowsEntryForTest
#if defined(TEST_LITE_INSTALLER)
#include "../exe-lite/src/main.cpp"
#else
#include "../exe/src/main.cpp"
#endif
#undef wmain
#undef wWinMain
#include <winsock2.h>
#include <aclapi.h>

static void require(bool value, const char *message) {
    if (!value)
        throw std::runtime_error(message);
}
static std::string contents(const fs::path &file) {
    std::ifstream in(file, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), {});
}

static std::vector<std::wstring> windowTexts; // Of the windows in which withClicks clicked, one for each click.

template <class F> static void withClicks(HDESK desktop, const std::vector<std::wstring> &buttons, F operation) {
    bool clicked = true;
    windowTexts.clear();
    std::thread automation([&] {
        if (!SetThreadDesktop(desktop)) {
            clicked = false;
            return;
        }
        for (const auto &label : buttons) {
            HWND button = nullptr;
            for (int i = 0; i < 200 && !button; ++i) {
                HWND dialog = FindWindowW(L"EasyInject.DarkDialog", nullptr);
                if (dialog && (GetWindowLongPtrW(dialog, GWL_STYLE) & WS_VISIBLE))
                    button = FindWindowExW(dialog, nullptr, L"Button", label.c_str());
                if (!button)
                    Sleep(25);
            }
            if (!button) {
                clicked = false;
                return;
            }
            wchar_t text[2000]{};
            GetWindowTextW(FindWindowExW(GetParent(button), nullptr, L"Static", nullptr), text, 2000);
            windowTexts.push_back(text);
            DWORD_PTR result = 0;
            if (!SendMessageTimeoutW(button, BM_CLICK, 0, 0, SMTO_ABORTIFHUNG, 5000, &result)) {
                clicked = false;
                return;
            }
            Sleep(50);
        }
    });
    try {
        operation();
    } catch (...) {
        automation.join();
        throw;
    }
    automation.join();
    require(clicked, "UI automation failed");
}

// Answers one local HTTP request per response, in order. A length above the body size is a dropped connection.
struct HttpResponse {
    std::string body;
    size_t length;
    bool staysOpen = false; // Until the client gives up.
};
class HttpServer {
    SOCKET listener_ = INVALID_SOCKET;
    std::vector<HttpResponse> responses_;
    std::thread thread_;

  public:
    int port = 0;
    HttpServer() {
        WSADATA data;
        WSAStartup(MAKEWORD(2, 2), &data);
        listener_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int size = sizeof(address);
        require(bind(listener_, reinterpret_cast<sockaddr *>(&address), size) == 0 && listen(listener_, 4) == 0 &&
                    getsockname(listener_, reinterpret_cast<sockaddr *>(&address), &size) == 0,
                "local HTTP server");
        port = ntohs(address.sin_port);
    }
    ~HttpServer() {
        closesocket(listener_);
        if (thread_.joinable())
            thread_.join();
        WSACleanup();
    }
    void answer(std::vector<HttpResponse> responses) {
        if (thread_.joinable())
            thread_.join();
        responses_ = std::move(responses);
        thread_ = std::thread([this] {
            for (const auto &response : responses_) {
                SOCKET client = accept(listener_, nullptr, nullptr);
                if (client == INVALID_SOCKET)
                    return;
                std::string request;
                char buffer[2048];
                for (int n; request.find("\r\n\r\n") == std::string::npos && (n = recv(client, buffer, sizeof(buffer), 0)) > 0;)
                    request.append(buffer, n);
                const std::string reply = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " +
                                          std::to_string(response.length) + "\r\n\r\n" + response.body;
                send(client, reply.data(), static_cast<int>(reply.size()), 0);
                if (!response.staysOpen)
                    shutdown(client, SD_SEND);
                while (recv(client, buffer, sizeof(buffer), 0) > 0) {
                }
                closesocket(client);
            }
        });
    }
};

// The folder and its link are the same place for the watcher, and so is another case.
static void testGameFolderMatching(const fs::path &root) {
    const auto real = root / L"real \u00c9", link = root / L"link", sibling = root / L"real \u00c9 2";
    fs::create_directories(real);
    fs::create_directories(sibling);
    require(ProcessCapture::run(L"cmd.exe /D /S /C \"mklink /J \"" + link.wstring() + L"\" \"" + real.wstring() + L"\"\"")
                    .exitCode == 0, "create a junction");
    const auto matches = [](const fs::path &target, const fs::path &cwd) {
        PathSet dirs;
        addDirWithLinks(dirs, target);
        return containsDir(dirs, cwd.wstring() + L"\\");
    };
    require(matches(real, real) && matches(link, link), "same path");
    require(matches(link, real) && matches(real, link), "a junction matches its target in both directions");
    require(matches(real, root / L"REAL \u00e9") && matches(root / L"LINK", real), "case does not matter");
    require(!matches(real, sibling) && !matches(link, sibling) && !matches(link, root), "other folders do not match");
    require(!containsDir({}, L""), "an unreadable working directory does not match");
    fs::remove(link);
}

// A stand-in for a launcher that was opened after the install, so the uninstall has to close it.
static void testUninstallClosesLauncher(HDESK desktop, const fs::path &root) {
    const auto folder = root / L"launcher", data = folder / L"my data \u914d";
    fs::create_directories(data);
    const auto exe = folder / (L"easyinject-launcher-" + std::to_wstring(GetCurrentProcessId()) + L".exe");
    const auto cfg = folder / L"instance.cfg", marker = data / L"restarted.txt";
    fs::copy_file(getExePath(), exe);
    ConfigFile::write(cfg, "[General]\r\nWrapperCommand=C:/toolscreen-wrapper.exe\r\nOverrideCommands=true\r\n");
    const auto names = InstanceConfig::launcherImageNames;
    InstanceConfig::launcherImageNames = {exe.filename().wstring()};
    std::wstring command = L"\"" + exe.wstring() + L"\" --sleep-test --dir \"" + data.wstring() + L"\"";
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION launcher{};
    require(CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup,
                           &launcher),
            "start the launcher");
    Sleep(500);
    InstanceConfig::saveLaunchers(); // The install saved it too. It must not be started twice.
    withClicks(desktop, {L"Uninstall", L"Uninstall", L"Done"}, [&] { showInstallSuccessDialogWithUninstall(cfg, folder); });
    const bool closed = WaitForSingleObject(launcher.hProcess, 0) == WAIT_OBJECT_0;
    if (!closed) TerminateProcess(launcher.hProcess, 0);
    CloseHandle(launcher.hThread);
    CloseHandle(launcher.hProcess);
    require(closed && contents(cfg) == "[General]\r\n", "the launcher is closed before the uninstall");
    InstanceConfig::restartLaunchers();
    for (int i = 0; i < 200 && contents(marker).empty(); ++i) Sleep(25);
    Sleep(500);
    InstanceConfig::launcherImageNames = names;
    require(contents(marker) == "started\n", "the launcher is started once with its data folder");
}

// The user can leave ATLauncher open, and a file can be open in another program.
static void testUninstallProblems(HDESK desktop, const fs::path &root) {
    const auto folder = root / L"problems";
    fs::create_directories(folder);
    const auto json = folder / L"instance.json", cfg = folder / L"instance.cfg";
    const std::string installed = R"({"launcher":{"wrapperCommand":"C:/toolscreen-wrapper.exe"}})";
    ConfigFile::write(json, installed);
    ConfigFile::write(cfg, "[General]\r\nWrapperCommand=C:/toolscreen-wrapper.exe\r\n");
    const auto names = InstanceConfig::atLauncherImageNames;
    InstanceConfig::atLauncherImageNames = {getExePath().filename().wstring()};
    withClicks(desktop, {L"Install", L"Install", L"Cancel"}, [&] {
        const auto result = InstanceConfig::changeJson(json, folder);
        require(!result.success && result.cancelled, "Install checks again, and Cancel ends the installation");
    });
    withClicks(desktop, {L"Uninstall", L"Uninstall", L"Cancel", L"Done"}, [&] { showInstallSuccessDialogWithUninstall(json, folder); });
    InstanceConfig::atLauncherImageNames = names;
    require(contents(json) == installed, "nothing is changed while ATLauncher is open");

    const HANDLE file = CreateFileW(cfg.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    const auto launchers = InstanceConfig::launcherImageNames;
    InstanceConfig::launcherImageNames = {L"no launcher.exe"}; // Closes nothing on the PC that runs this test.
    withClicks(desktop, {L"Uninstall", L"Uninstall", L"Close", L"Done"}, [&] { showInstallSuccessDialogWithUninstall(cfg, folder); });
    CloseHandle(file);
    InstanceConfig::launcherImageNames = launchers;
    require(windowTexts[2].find(L"Access to instance.cfg was denied.") != std::wstring::npos &&
                windowTexts[2].find(cfg.wstring()) != std::wstring::npos,
            "the window names the file that is in use");
}

#if !defined(TEST_LITE_INSTALLER)
static void testDefenderWindows(HDESK desktop) {
    const auto run = [&](std::vector<std::wstring> buttons, bool canAdd, bool isPresent) {
        int added = 0;
        bool result = false;
        withClicks(desktop, buttons, [&] {
            result = allowInDefender(brand(), L"C:\\dlls", [&] { ++added; return canAdd; }, [&] { return isPresent; });
        });
        return std::pair(result, added);
    };
    require(run({L"Exit"}, true, true) == std::pair(false, 0), "Exit stops the installation");
    require(run({L"Add exclusions"}, true, false) == std::pair(true, 1), "the exclusions are added");
    require(run({L"Skip", L"Go back", L"Skip", L"Continue"}, true, false) == std::pair(true, 0), "nothing is added after Skip");
    require(run({L"Add exclusions", L"Try again", L"Skip", L"Go back", L"Exit"}, false, false) == std::pair(false, 2),
            "Try again asks Windows again, and Go back returns to the window before");
    require(run({L"Add exclusions", L"I\u2019ve added them"}, false, true) == std::pair(true, 1), "the user added them");
    require(run({L"Add exclusions", L"I\u2019ve added them", L"Continue"}, false, false) == std::pair(true, 1),
            "the installation goes on if the exclusions cannot be checked");
}

static void testPowerShellPaths() {
    const auto result = ProcessCapture::run(L"\"" + getPowerShellExePath() + L"\" -NoProfile -NonInteractive -Command \""
        + Defender::POWERSHELL_UTF8_OUTPUT + L"'C:\\Users\\Jos\u00e9 \u914d'\"");
    require(result.exitCode == 0 && trim(result.output) == toUtf8(L"C:\\Users\\Jos\u00e9 \u914d"), "PowerShell prints paths as UTF-8");
}
#endif

#if !defined(TEST_LITE_INSTALLER) && !defined(EASYINJECT_REDUCED_AV_HEURISTICS)
static void testLockedScript(const fs::path &root) {
    const auto marker = root / L"script ran.txt";
    fs::path used;
    bool writable = true;
    int exitCode = -1;
    require(Defender::runLockedScript("param([string]$OutFile)\n'ran' | Out-File -FilePath $OutFile -Encoding ASCII\nexit 3\n", [&](const fs::path &script) {
        used = script;
        HANDLE file = CreateFileW(script.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        writable = file != INVALID_HANDLE_VALUE;
        if (writable) CloseHandle(file);
        if (DeleteFileW(script.c_str())) writable = true;
        exitCode = execCommandCapture(L"\"" + getPowerShellExePath() + L"\" -NoProfile -ExecutionPolicy Bypass -File \"" +
                                      script.wstring() + L"\" -OutFile \"" + marker.wstring() + L"\"").exitCode;
    }), "write the script");
    require(!writable, "the script cannot be changed or deleted while it runs");
    require(exitCode == 3 && trim(contents(marker)) == "ran", "PowerShell runs the locked script");
    require(!used.empty() && !fs::exists(used), "the script is deleted");
}
#endif

// The installed EXE is running during an update, so start it before replacing it.
static void testReplaceRunningExe(const fs::path &root) {
    auto folder = root / L"100% jos\u00e9! \u914d\u7f6e";
    fs::create_directories(folder);
    const auto target = folder / L"Toolscreen.exe", downloaded = folder / L"update.exe";
    fs::copy_file(getExePath(), target);
    ConfigFile::write(downloaded, "new version");
    std::wstring command = L"\"" + target.wstring() + L"\" --sleep-test";
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION running{};
    require(CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup,
                           &running),
            "start the installed EXE");
    std::string error;
    bool missingRejected = false;
    try {
        try {
            UpdateInstall::replaceExe(folder / L"missing.exe", target);
        } catch (const std::exception &) {
            missingRejected = fs::exists(target) && !fs::exists(UpdateInstall::previousExe(target));
        }
        UpdateInstall::replaceExe(downloaded, target);
    } catch (const std::exception &e) {
        error = e.what();
    }
    TerminateProcess(running.hProcess, 0);
    WaitForSingleObject(running.hProcess, 10000);
    CloseHandle(running.hThread);
    CloseHandle(running.hProcess);
    require(error.empty() && contents(target) == "new version", "replace the running EXE");
    require(missingRejected, "a failed update puts the installed EXE back");
    UpdateInstall::removePreviousExe(target);
    require(!fs::exists(UpdateInstall::previousExe(target)), "remove the previous EXE");
}

// The whole update from the release check to the replaced EXE, with only the dialogs automated.
static void testUpdate(HDESK desktop) {
    const auto projectName = g_projectName;
    g_projectName = "EasyInject-update-test-" + std::to_string(GetCurrentProcessId());
    g_version = "1.0";
    const auto target = getExeDir() / getStableExeFileName();
    const auto profileFolder = getPreferredPersistentDllDir().parent_path();
    ConfigFile::write(target, "old version");
    HttpServer server;
    const std::string url = "http://127.0.0.1:" + std::to_string(server.port);
    g_updateApiUrl = url + "/latest";
    const std::string update(300000, 'x');
    const auto run = [&](size_t releaseSize, size_t length, std::vector<std::wstring> buttons) {
        const std::string release = R"({"tag_name":"v2.0","assets":[{"name":"any-reduced-av-heuristics.exe","size":)" + std::to_string(releaseSize) +
                                    R"(,"browser_download_url":")" + url + R"(/any.exe"}]})";
        server.answer({{release, release.size()}, {update, length}});
        bool updated = false;
        withClicks(desktop, buttons, [&] { updated = Updater::maybeUpdate(); });
        return updated;
    };
    server.answer({{R"({"tag_name":"v2.0")", 500}});
    require(!Http::get(toWide(g_updateApiUrl)).success, "a reply that stops early is not used");
    {
        HttpServer silent;
        const auto start = GetTickCount64();
        require(!Http::get(L"http://127.0.0.1:" + std::to_wstring(silent.port) + L"/", 300).success &&
                    GetTickCount64() - start < 5000,
                "a server that never answers does not hold up the launch");
    }
    require(!run(1000000, 1000000, {L"Update", L"OK"}) && contents(target) == "old version",
            "a download that stops early is not installed");
    require(!run(400000, update.size(), {L"Update", L"OK"}) && contents(target) == "old version",
            "a download with another size than the release is not installed");
    require(run(update.size(), update.size(), {L"Update"}) && contents(target) == update,
            "the update is installed before the user is told so");
    fs::remove(target);
    UpdateInstall::removePreviousExe(target);
    fs::remove_all(profileFolder);
    fs::remove_all(fs::temp_directory_path() / toWide(g_projectName + "-update"));
    g_updateApiUrl.clear();
    g_projectName = projectName;
    g_version = "test";
}

// The watcher used to end at its second log line in a folder whose name the ANSI code page does not have.
static void testWatcherInUnicodeFolder(const fs::path &root) {
    const auto game = root / L"\u914d\u7f6e \U0001F600" / L"minecraft";
    fs::create_directories(game);
    const auto exe = game / L"Toolscreen.exe", log = game.parent_path() / LOG_FILE_NAME;
    fs::copy_file(getExePath(), exe);
    std::wstring command = L"\"" + exe.wstring() + L"\" --watcher";
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION watcher[2]{};
    require(CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, game.c_str(),
                           &startup, &watcher[0]),
            "start the watcher");
    bool polled = false;
    for (int i = 0; i < 200 && !(polled = contents(log).find("Poll #1") != std::string::npos); ++i)
        Sleep(25);
    require(polled, "the watcher waits for the game in a folder with any name");
    require(CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, game.c_str(),
                           &startup, &watcher[1]),
            "start a second watcher");
    const bool firstStopped = WaitForSingleObject(watcher[0].hProcess, 10000) == WAIT_OBJECT_0;
    const bool secondRuns = WaitForSingleObject(watcher[1].hProcess, 1000) == WAIT_TIMEOUT;
    for (auto &process : watcher) {
        TerminateProcess(process.hProcess, 0);
        WaitForSingleObject(process.hProcess, 10000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    require(firstStopped && secondRuns, "only the watcher of the newest launch keeps waiting");
}

// After a failed launch the watcher waits on, and the user may want to move or rename the instance.
static void testWatcherLetsTheInstanceBeMoved(const fs::path &root) {
    const auto instance = root / L"move", moved = root / L"moved", game = instance / L".minecraft";
    fs::create_directories(game);
    ConfigFile::write(instance / L"instance.cfg", "");
    const auto name = L"EasyInject-move-" + std::to_wstring(GetCurrentProcessId()) + L".exe";
    const auto exe = game / name;
    fs::copy_file(getExePath(), exe);
    require(WatcherProcess::spawn(L"\"" + exe.wstring() + L"\" --watcher", game, game / L"watcher-stdio.log"), "start the watcher");
    HANDLE watcher = nullptr;
    for (const auto &process : ProcessTree::snapshot())
        if (process.exeName == name)
            watcher = OpenProcess(SYNCHRONIZE | PROCESS_TERMINATE, FALSE, process.id);
    require(watcher != nullptr, "find the watcher");
    bool polled = false, renamed = false;
    for (int i = 0; i < 200 && !(polled = contents(instance / LOG_FILE_NAME).find("Poll #1") != std::string::npos); ++i)
        Sleep(25);
    const bool waits = WaitForSingleObject(watcher, 1500) == WAIT_TIMEOUT;
    // The file is open for a moment when the watcher logs something.
    for (int i = 0; i < 40 && !renamed; ++i) {
        std::error_code error;
        fs::rename(instance, moved, error);
        renamed = !error;
        if (!renamed)
            Sleep(50);
    }
    const bool stopped = WaitForSingleObject(watcher, 5000) == WAIT_OBJECT_0;
    TerminateProcess(watcher, 0);
    WaitForSingleObject(watcher, 10000);
    CloseHandle(watcher);
    require(polled && waits, "the watcher waits while the instance is in its place");
    require(renamed, "the instance can be moved while the watcher waits");
    require(stopped && !fs::exists(instance), "the watcher ends after the instance was moved");
}

// The full installer has compressed DLLs, the lite one does not.
static std::string packed(const std::string &dll) {
#ifdef TEST_LITE_INSTALLER
    return dll;
#else
    COMPRESSOR_HANDLE handle = nullptr;
    SIZE_T size = 0;
    std::string out(dll.size() + 65536, '\0');
    const bool ok = CreateCompressor(COMPRESS_ALGORITHM_LZMS, nullptr, &handle) && Compress(handle, dll.data(), dll.size(), out.data(), out.size(), &size);
    if (handle)
        CloseCompressor(handle);
    require(ok, "compress a DLL");
    const uint64_t fullSize = dll.size();
    return std::string(PayloadCompression::MARKER, sizeof(PayloadCompression::MARKER)) + std::string(reinterpret_cast<const char *>(&fullSize), sizeof(fullSize)) +
           out.substr(0, size);
#endif
}

// Adds the resources that a packaged installer has. The program and the DLLs still work with the version at their end.
static fs::path makeInstaller(const fs::path &path, const std::string &version, const std::string &updateUrl = "", bool hasX64 = true) {
    wchar_t system[MAX_PATH];
    GetSystemDirectoryW(system, MAX_PATH);
    const std::string logger = contents(fs::path(system) / L"version.dll") + version, toolscreen = contents(fs::path(system) / L"winmm.dll") + version;
    std::vector<std::pair<int, std::string>> resources = {
        {BRANDING_RESOURCE_ID, "brand.name=Toolscreen\nbrand.version=" + version + "\nupdate.latestReleaseApiUrl=" + updateUrl + "\n"},
        {DLL_INDEX_RESOURCE_ID, "1001|liblogger_x64.dll\n1003|liblogger_arm64.dll\n1004|Toolscreen_arm64.dll\n"
                                "1005|VK_LAYER_TOOLSCREEN_obs_redirect.json\n1006|toolscreen-wrapper.exe\n" + std::string(hasX64 ? "1002|Toolscreen_x64.dll\n" : "")},
        {1001, packed(logger)}, {1002, packed(toolscreen)}, {1003, "ARM " + logger}, {1004, packed("ARM " + toolscreen)}, {1005, "{}" + version},
        {1006, contents(getExePath()) + version}};
    fs::create_directories(path.parent_path());
    fs::copy_file(getExePath(), path, fs::copy_options::overwrite_existing);
    // A virus scanner can hold the new EXE for a moment.
    for (int attempt = 0;; ++attempt) {
        HANDLE update = BeginUpdateResourceW(path.c_str(), FALSE);
        bool ok = update != nullptr;
        for (const auto &[id, data] : resources)
            ok = ok && UpdateResourceW(update, RT_RCDATA, MAKEINTRESOURCEW(id), 0, const_cast<char *>(data.data()), static_cast<DWORD>(data.size()));
        if (update && EndUpdateResourceW(update, !ok) && ok)
            return path;
        require(attempt < 40, "add the resources");
        Sleep(100);
    }
}

// Whether the folder has all files of that version, and how many other files it has.
static void requireWrapperFolder(const fs::path &folder, const std::string &version, const fs::path &installer, int otherFiles = 0) {
    int files = 0;
    for (const auto &entry : fs::recursive_directory_iterator(folder))
        files += entry.is_regular_file();
    const auto endsWith = [&](const wchar_t *name) {
        const auto data = contents(folder / name);
        return data.size() > version.size() && data.compare(data.size() - version.size(), version.size(), version) == 0;
    };
    for (const auto *name : {L"x64\\Toolscreen.dll", L"x64\\liblogger_x64.dll", L"x64\\VK_LAYER_TOOLSCREEN_obs_redirect.json", L"arm64\\Toolscreen.dll",
                             L"arm64\\liblogger_arm64.dll", L"arm64\\VK_LAYER_TOOLSCREEN_obs_redirect.json", L"toolscreen-wrapper.exe"})
        require(endsWith(name), ("installed version of " + fs::path(name).u8string()).c_str());
    require(contents(folder / L"Toolscreen.exe") == contents(installer), "the installer is the helper");
    require(files == 8 + otherFiles, "the number of files in the wrapper folder");
}

struct Program {
    HANDLE process = nullptr;
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    Program(const fs::path &exe, const std::wstring &arguments, const fs::path &workingDir, std::wstring desktop = {}, const fs::path &output = {}) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
        SECURITY_ATTRIBUTES inherit{sizeof(inherit), nullptr, TRUE};
        std::wstring command = L"\"" + exe.wstring() + L"\" " + arguments;
        STARTUPINFOW startup{sizeof(startup)};
        if (!desktop.empty())
            startup.lpDesktop = desktop.data();
        if (!output.empty()) {
            startup.dwFlags = STARTF_USESTDHANDLES;
            startup.hStdOutput = startup.hStdError =
                CreateFileW(output.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &inherit, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        }
        PROCESS_INFORMATION started{};
        const bool ok = CreateProcessW(nullptr, command.data(), nullptr, nullptr, !output.empty(), CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr,
                                       workingDir.c_str(), &startup, &started);
        if (startup.hStdOutput)
            CloseHandle(startup.hStdOutput);
        require(ok, "start a program");
        AssignProcessToJobObject(job, started.hProcess);
        ResumeThread(started.hThread);
        CloseHandle(started.hThread);
        process = started.hProcess;
    }
    ~Program() {
        TerminateJobObject(job, 0);
        WaitForSingleObject(process, 10000);
        CloseHandle(process);
        CloseHandle(job);
    }
    Program(const Program &) = delete;
    Program &operator=(const Program &) = delete;
    DWORD wait(DWORD milliseconds = 15000) {
        DWORD exitCode = 99;
        if (WaitForSingleObject(process, milliseconds) == WAIT_OBJECT_0)
            GetExitCodeProcess(process, &exitCode);
        return exitCode;
    }
};

struct Variable {
    const wchar_t *name;
    Variable(const wchar_t *name, const std::wstring &value) : name(name) { SetEnvironmentVariableW(name, value.c_str()); }
    ~Variable() { SetEnvironmentVariableW(name, nullptr); }
};

static DWORD runInstaller(HDESK desktop, const std::wstring &desktopName, const fs::path &folder,
                          const std::vector<std::wstring> &buttons, const fs::path &source = getExePath()) {
    fs::create_directories(folder);
    fs::copy_file(source, folder / L"installer.exe", fs::copy_options::overwrite_existing);
    DWORD exitCode = 0;
    withClicks(desktop, buttons, [&] { exitCode = Program(folder / L"installer.exe", L"--install-test", folder, desktopName).wait(); });
    return exitCode;
}

// Nothing may be copied before the installer knows that it can install here.
static void testInstallerFolders(HDESK desktop, const std::wstring &desktopName, const fs::path &root) {
    const auto files = [](const fs::path &folder) { return std::distance(fs::directory_iterator(folder), fs::directory_iterator()); };
    const auto downloads = root / L"downloads", gd = root / L"gdlauncher";
    require(runInstaller(desktop, desktopName, downloads, {L"Close"}) == 1 && files(downloads) == 1,
            "outside an instance the installer only explains the setup");
    fs::create_directories(gd);
    const std::string json = R"({"name":"Test","game_configuration":{}})";
    ConfigFile::write(gd / L"instance.json", json);
    require(runInstaller(desktop, desktopName, gd, {L"Close"}) == 1 && files(gd) == 2 && contents(gd / L"instance.json") == json,
            "a GDLauncher instance is not changed");
    const auto stable = downloads / L"EasyInjectBundled.exe";
    ConfigFile::write(stable, "old version");
    require(runInstaller(desktop, desktopName, downloads, {L"Close"}) == 1 && contents(stable) == contents(getExePath()),
            "an EXE that was set up by hand is still replaced, without asking about Defender");
    require(!fs::exists(getPreferredPersistentDllDir()), "nothing is written for other folders");
}

// The whole installation in each launcher. All instances get the same folder with the files.
static void testInstall(HDESK desktop, const std::wstring &desktopName, const fs::path &root) {
    const auto one = makeInstaller(root / L"one.exe", "1.0"), two = makeInstaller(root / L"two.exe", "2.0");
    g_projectName = "Toolscreen"; // The brand of the installers, for the paths below.
    const auto dlls = getPreferredPersistentDllDir(), wrapper = dlls / L"wrapper";
    const auto path = wrapper.generic_u8string() + "/toolscreen-wrapper.exe";
    std::vector<std::wstring> defender;
#if !defined(TEST_LITE_INSTALLER)
    if (!Defender::isExclusionPresent(dlls.wstring()))
        defender = {L"Skip", L"Continue"};
#endif
    const auto install = [&](const fs::path &folder, const fs::path &installer, std::vector<std::wstring> buttons) {
        buttons.insert(buttons.begin(), defender.begin(), defender.end());
        return runInstaller(desktop, desktopName, folder, buttons, installer);
    };

    // Prism Launcher, with a wrapper command for all instances.
    const auto prism = root / L"prism", instance = prism / L"instances" / L"1.16.1", cfg = instance / L"instance.cfg";
    fs::create_directories(instance / L".minecraft");
    ConfigFile::write(prism / L"prismlauncher.cfg", "[General]\r\nConfigVersion=1.2\r\nWrapperCommand=general\r\n");
    const std::string fresh = "[General]\r\nConfigVersion=1.2\r\nname=1.16.1\r\n[UI]\r\nsentinel=yes\r\n";
    ConfigFile::write(cfg, fresh);
    require(install(instance / L".minecraft", one, {L"Done"}) == 0, "install in Prism");
    const auto installed = contents(cfg);
    const auto value = [&](const char *name) { return InstanceCfg::value(InstanceConfig::readLines(cfg), name).value_or("-"); };
    require(value("WrapperCommand") == "\"" + path + "\"" && value("PreLaunchCommand") == "-" && value("OverrideCommands") == "true",
            "only our wrapper command, in place of the one from the launcher");
    require(installed.find("WrapperCommand=\"\\\"") != std::string::npos && installed.find("\\x914d\\x7f6e ") != std::string::npos,
            "in the form that Qt reads");
    requireWrapperFolder(wrapper, "1.0", one);
    require(fs::exists(instance / L"prelaunch.txt") && !fs::exists(instance / L"Toolscreen.exe") &&
                !fs::exists(instance / L".minecraft" / L"Toolscreen.exe") && std::distance(fs::directory_iterator(dlls), fs::directory_iterator()) == 1,
            "no file in the instance except prelaunch.txt");
    require(install(instance / L".minecraft", one, {L"Done"}) == 0 && contents(cfg) == installed, "reinstall in Prism");
    require(install(instance / L".minecraft", one, {L"Uninstall", L"Uninstall", L"Done"}) == 0 && contents(cfg) == fresh, "uninstall in Prism");
    requireWrapperFolder(wrapper, "1.0", one);

    // An older setup of the EXE, with files that a watcher used.
    ConfigFile::write(cfg, "[General]\r\nConfigVersion=1.2\r\nOverrideCommands=true\r\nPreLaunchCommand=\"\\\"$INST_DIR/Toolscreen.exe\\\" --prelaunch\"\r\n");
    ConfigFile::write(instance / L"Toolscreen.exe", "old version");
    ConfigFile::write(dlls / L"Toolscreen.dll", "old DLL");
    ConfigFile::write(wrapper / L"Toolscreen.jar", "the JAR installed last");
    require(install(instance, two, {L"Done"}) == 0, "upgrade in Prism");
    require(value("WrapperCommand") == "\"" + path + "\"" && value("PreLaunchCommand") == "-", "the old pre-launch command is gone");
    require(contents(instance / L"Toolscreen.exe") == contents(two), "an EXE from an older setup is replaced");
    require(contents(dlls / L"Toolscreen.dll") == "old DLL", "the DLLs of older setups stay");
    requireWrapperFolder(wrapper, "2.0", two);

    // The watcher of an older setup writes its own version, without touching the wrapper's.
    require(Program(one, L"--extract-test", root).wait() == 0, "extract as the watcher does");
    const auto extracted = contents(dlls / L"Toolscreen.dll");
    require(extracted.size() > 3 && extracted.substr(extracted.size() - 3) == "1.0" && !fs::exists(dlls / L"toolscreen-wrapper.exe"),
            "the watcher extracts its DLLs only");
    requireWrapperFolder(wrapper, "2.0", two);

    // The old command does nothing next to the new one.
    ConfigFile::write(instance / L"prelaunch.txt", "echo x>ran.txt\r\nexit /b 9\r\n");
    fs::copy_file(two, instance / L"Toolscreen.exe", fs::copy_options::overwrite_existing);
    require(Program(instance / L"Toolscreen.exe", L"--prelaunch", instance).wait() == 0 && !fs::exists(instance / L"ran.txt"), "--prelaunch next to the wrapper");
    ConfigFile::write(cfg, "[General]\r\n" "OverrideCommands=true\r\nPreLaunchCommand=x\r\n");
    require(Program(instance / L"Toolscreen.exe", L"--prelaunch", instance).wait() == 1 && fs::exists(instance / L"ran.txt"), "--prelaunch in an older setup");

    // ATLauncher cannot have a space in the path, and the folder of this test has some.
    const auto at = root / L"at" / L"instances" / L"Minecraft", json = at / L"instance.json";
    fs::create_directories(at);
    fs::create_directories(root / L"at" / L"configs");
    ConfigFile::write(root / L"at" / L"configs" / L"ATLauncher.json", R"({"enableCommands":true,"wrapperCommand":"a %command%"})");
    ConfigFile::write(json, R"({"launcher":{"preLaunchCommand":"\"$INST_DIR/Toolscreen.exe\" --prelaunch"}})");
    std::string shortPath;
    try {
        shortPath = WrapperInstall::commandPath(wrapper, WrapperInstall::Limit::Space);
    } catch (const WrapperCommand::Unsupported &) {
    }
    if (shortPath.empty()) {
        require(runInstaller(desktop, desktopName, at, {L"Close"}, two) == 1 && windowTexts[0].find(wrapper.wstring()) != std::wstring::npos,
                "without a short path the window names the folder");
    } else {
        require(install(at, two, {L"Done"}) == 0 && fs::exists(at / L"prelaunch.txt"), "install into an ATLauncher instance named Minecraft");
        const auto launcher = InstanceConfig::readJson(json)["launcher"];
        require(launcher["wrapperCommand"] == shortPath && launcher["enableCommands"] == true && !launcher.contains("preLaunchCommand") &&
                    shortPath.find(' ') == std::string::npos, "the wrapper command in ATLauncher");
        require(install(at, two, {L"Uninstall", L"Uninstall", L"Done"}) == 0 && InstanceConfig::readJson(json)["launcher"].empty(), "uninstall in ATLauncher");
        const std::string script = R"({"launcher":{"enableCommands":true,"wrapperCommand":"sh -c %\"command\"%"}})";
        ConfigFile::write(json, script);
        require(install(at, two, {L"Done"}) == 0 && InstanceConfig::readJson(json)["launcher"]["wrapperCommand"] == shortPath, "a script is replaced");
        require(install(at, two, {L"Uninstall", L"Uninstall", L"Done"}) == 0 && InstanceConfig::readJson(json) == InstanceJson::Json::parse(script) &&
                    !ReplacedCommand::read(at), "and comes back");
    }

    // Modrinth App, both kinds of database.
    const auto profile = root / L"named" / L"profiles" / L"minecraft", modern = root / L"modern" / L"profiles" / L"game";
    const auto create = [](const fs::path &folder, const char *sql) {
        fs::create_directories(folder);
        sqlite3 *db = nullptr;
        const auto database = folder.parent_path().parent_path() / L"app.db";
        const bool ok = sqlite3_open(database.u8string().c_str(), &db) == SQLITE_OK && sqlite3_exec(db, sql, nullptr, nullptr, nullptr) == SQLITE_OK;
        sqlite3_close(db);
        require(ok, "profile fixture");
        return database;
    };
    const auto read = [](const fs::path &database, const char *sql) {
        Modrinth::Database db(database);
        Modrinth::Statement query(db, sql);
        require(query.row(), "profile row");
        return query.text(0);
    };
    const auto oldDatabase = create(profile, "CREATE TABLE profiles(path TEXT PRIMARY KEY,override_hook_pre_launch TEXT,override_hook_wrapper TEXT); "
                                             "INSERT INTO profiles VALUES('minecraft','echo mine',NULL)");
    ConfigFile::write(profile.parent_path() / L"prelaunch.txt", "echo old");
    require(install(profile, two, {L"Done"}) == 0, "install into a Modrinth profile named minecraft");
    require(!fs::exists(profile / L"prelaunch.txt"), "an empty prelaunch.txt would hide the one in the parent folder");
    const auto *hooks = "SELECT ifnull(override_hook_wrapper,'-')||'|'||override_hook_pre_launch FROM profiles";
    require(read(oldDatabase, hooks) == "\"" + path + "\"|echo mine", "hooks of a Modrinth profile");
    require(install(profile, two, {L"Uninstall", L"Uninstall", L"Done"}) == 0 && read(oldDatabase, hooks) == "-|echo mine", "uninstall in Modrinth");
    const auto database = create(modern, "CREATE TABLE settings(hook_wrapper TEXT, sandbox BLOB); INSERT INTO settings VALUES(NULL,jsonb('{\"mode\":\"always\"}')); "
                                         "CREATE TABLE instances(id TEXT PRIMARY KEY,path TEXT); CREATE TABLE instance_launch_overrides(instance_id TEXT PRIMARY "
                                         "KEY,overrides BLOB); INSERT INTO instances VALUES('id1','game')");
    require(runInstaller(desktop, desktopName, modern, {L"Close"}, two) == 1 && windowTexts[0].find(L"sandbox") != std::wstring::npos &&
                read(database, "SELECT count(*) FROM instance_launch_overrides") == "0", "a sandboxed instance is refused");
    Modrinth::Database(database, true).exec("UPDATE settings SET sandbox=NULL");
    require(install(modern, two, {L"Done"}) == 0 && read(database, "SELECT json_extract(overrides,'$.hooks.wrapper') FROM instance_launch_overrides") ==
                "\"" + path + "\"", "install in the current Modrinth App");

    // Without the files for x64 nothing is changed.
    ConfigFile::write(cfg, fresh);
    require(install(instance, makeInstaller(root / L"incomplete.exe", "3.0", "", false), {L"Close"}) == 1 && contents(cfg) == fresh, "an incomplete installer");
    requireWrapperFolder(wrapper, "2.0", two);
}

#if !defined(TEST_LITE_INSTALLER)
// Once Defender got an exclusion, the stand-in for the launcher cannot be closed anymore.
static void testExclusionWithOpenLauncher(HDESK desktop, const std::wstring &desktopName, const fs::path &root) {
    if (Defender::isExclusionPresent(getPreferredPersistentDllDir().wstring())) {
        std::cout << "SKIPPED: the exclusion with an open launcher, because Defender already excludes the folder of this test\n";
        return;
    }
    const auto installer = makeInstaller(root / L"exclusion.exe", "4.0");
    const auto folder = root / L"open launcher", cfg = folder / L"instance.cfg", elevated = folder / L"elevated.txt", marker = folder / L"restarted.txt";
    const auto exe = folder / (L"easyinject-open-launcher-" + std::to_wstring(GetCurrentProcessId()) + L".exe");
    const std::string fresh = "[General]\r\nConfigVersion=1.2\r\n";
    fs::create_directories(folder);
    fs::copy_file(getExePath(), exe);
    const Variable launcherName(L"EASYINJECT_TEST_LAUNCHER", exe.filename().wstring()), elevatedFile(L"EASYINJECT_TEST_ELEVATED", elevated.wstring());
    const auto install = [&](const std::vector<std::wstring> &buttons) {
        ConfigFile::write(cfg, fresh);
        fs::remove(marker);
        Program launcher(exe, L"--open-launcher-test \"" + elevated.wstring() + L"\" --dir \"" + folder.wstring() + L"\"", folder);
        Sleep(500);
        fs::copy_file(installer, folder / L"installer.exe", fs::copy_options::overwrite_existing);
        Program program(folder / L"installer.exe", L"--install-test", folder, desktopName); // Its end would also end the launcher that it opens.
        DWORD exitCode = 0;
        withClicks(desktop, buttons, [&] { exitCode = program.wait(); });
        const bool closed = WaitForSingleObject(launcher.process, 0) == WAIT_OBJECT_0;
        for (int i = 0; i < 80 && contents(marker).empty(); ++i) Sleep(25);
        fs::remove(elevated);
        return std::tuple(exitCode, closed, contents(marker));
    };
    require(install({L"Add exclusions", L"Done"}) == std::tuple(0u, true, std::string("started\n")), "the launcher is closed before the exclusion, and opened again");
    require(contents(cfg).find("toolscreen-wrapper.exe") != std::string::npos, "the wrapper command is there after the exclusion");
    require(install({L"Skip", L"Continue", L"Done"}) == std::tuple(0u, true, std::string("started\n")), "the launcher is closed without the exclusion too");
    {
        const Variable blocked(L"EASYINJECT_TEST_BLOCKED", L"1");
        require(install({L"Add exclusions", L"Exit"}) == std::tuple(1u, true, std::string("started\n")) && contents(cfg) == fresh,
                "a cancelled installation opens the launcher again");
    }
    for (const auto &buttons : {std::vector<std::wstring>{L"Skip", L"Continue", L"Close"}, {L"Add exclusions", L"Close"}}) {
        ConfigFile::write(elevated, "before the installation");
        const auto [exitCode, closed, restarted] = install(buttons);
        require(exitCode == 1 && !closed && contents(cfg) == fresh && windowTexts.back().find(L"did not close") != std::wstring::npos,
                "a launcher that stays open is no success, and stops before the exclusion");
    }
    require(contents(folder / LOG_FILE_NAME).find("(Windows error 5)") != std::string::npos, "the log says why");
}
#endif

// Nothing is reported as installed while a launcher could write its own settings back.
static void testUnknownLaunchers(const fs::path &root) {
    static int calls;
    const auto cfg = root / L"unknown" / L"instance.cfg";
    fs::create_directories(cfg.parent_path());
    const auto original = InstanceConfig::findProcesses;
    const auto uninstall = [&] {
        calls = 0;
        ConfigFile::write(cfg, "[General]\r\nWrapperCommand=C:/toolscreen-wrapper.exe\r\nOverrideCommands=true\r\n");
        ReplacedCommand::save(cfg.parent_path(), {"mine"});
        return InstanceConfig::changeCfgWithLaunchersClosed(cfg, {});
    };
    const auto names = InstanceConfig::launcherImageNames;
    InstanceConfig::launcherImageNames = {L"no launcher.exe"}; // Closes nothing on the PC that runs this test.
    const bool worked = uninstall().success && !ReplacedCommand::read(cfg.parent_path()) && contents(cfg).find("WrapperCommand=mine\r\n") != std::string::npos;
    InstanceConfig::findProcesses = [](const std::vector<std::wstring> &, bool *listed) {
        if (listed) *listed = false;
        return std::vector<ProcessUtils::ProcessInfo>{};
    };
    const bool withoutList = uninstall().success;
    const bool changed = contents(cfg).find("toolscreen-wrapper.exe") == std::string::npos;
    InstanceConfig::findProcesses = [](const std::vector<std::wstring> &, bool *listed) {
        if (listed) *listed = true;
        return ++calls < 3 ? std::vector<ProcessUtils::ProcessInfo>{} : std::vector<ProcessUtils::ProcessInfo>{{1, L"prismlauncher.exe"}};
    };
    const auto opened = uninstall();
    require(ReplacedCommand::read(cfg.parent_path()) == "mine", "the replaced command stays while a launcher can write ours back");
    InstanceConfig::findProcesses = original;
    InstanceConfig::launcherImageNames = names;
    require(worked && !withoutList && !changed, "nothing is changed without a list of the open programs");
    require(!opened.success && opened.failure.detail == L"Prism Launcher", "a launcher that was opened during the change");
}

// What the installation and the uninstallation leave in the files of MultiMC and ATLauncher.
static void testSettingsFiles(const fs::path &root) {
    // An instance that was exported from Prism Launcher and imported into MultiMC.
    const auto folder = root / L"mmc", instance = folder / L"instances" / L"a", cfg = instance / L"instance.cfg", wrapper = root / L"\u914d \u00c4";
    const auto path = wrapper.generic_u8string() + "/toolscreen-wrapper.exe";
    const std::string imported = "[General]\r\nConfigVersion=1.2\r\nOverrideCommands=true\r\nWrapperCommand=\\\"C:/My Tools/w.exe\\\" -x\r\n";
    fs::create_directories(instance);
    ConfigFile::write(folder / L"multimc.cfg", "");
    ConfigFile::write(cfg, imported);
    require(InstanceConfig::changeCfg(cfg, wrapper).success, "install in MultiMC");
    const std::string command = "[General]\r\nOverrideCommands=true\r\nWrapperCommand=\\\"C:/My Tools/w.exe\\\" -x";
    const std::string ours = "[General]\r\nOverrideCommands=true\r\nWrapperCommand=\\\"" + path + "\\\"\r\n";
    require(contents(cfg) == ours && ReplacedCommand::read(instance) == "\"C:/My Tools/w.exe\" -x", "in the form of MultiMC");
    require(InstanceConfig::changeCfg(cfg, wrapper).success && contents(cfg) == ours, "again in MultiMC");
    require(InstanceConfig::usesWrapper(instance), "the wrapper in MultiMC");
    require(InstanceConfig::changeCfg(cfg, {}).success && contents(cfg) == command + "\r\n", "uninstall in MultiMC");
    ConfigFile::write(folder / L"prismlauncher.cfg", "[General]\r\nConfigVersion=1.2\r\nWrapperCommand=\"C:/toolscreen-wrapper.exe\"\r\n");
    ConfigFile::write(cfg, "[General]\r\nConfigVersion=1.2\r\nOverrideCommands=true\r\n");
    require(InstanceConfig::usesWrapper(instance), "the wrapper from the settings of the launcher");
    require(InstanceConfig::changeCfg(cfg, wrapper).success && contents(cfg).find("ConfigVersion=1.2") != std::string::npos &&
                contents(cfg).find("\\x914d \\xc4/") != std::string::npos, "the version decides beside the settings of Prism Launcher");

    // Commands in ATLauncher that the player turned off.
    const auto json = root / L"atl" / L"instances" / L"a" / L"instance.json", copy = json.parent_path() / L"instance.json.before-toolscreen";
    fs::create_directories(json.parent_path());
    fs::create_directories(root / L"atl" / L"configs");
    ConfigFile::write(root / L"atl" / L"configs" / L"ATLauncher.json", R"({"enableCommands":false,"preLaunchCommand":"D:/gone.bat"})");
    const std::string before = "{ \"id\": \"x\",  \"launcher\": {\"wrapperCommand\":\"off\",\"postExitCommand\":\"D:/also gone.bat\"} }";
    ConfigFile::write(json, before);
    const auto change = [&](const fs::path &wrapperDir) { return InstanceConfig::changeJson(json, wrapperDir).success; };
    for (int i = 0; i < 2; ++i) {
        require(change(L"C:\\w") && contents(copy) == before, "the file from before is kept, also after a reinstall");
        require(InstanceConfig::readJson(json)["launcher"].dump() == R"({"wrapperCommand":"C:/w/toolscreen-wrapper.exe","preLaunchCommand":"cmd /c exit 0","enableCommands":true})",
                "only our command is active");
        require(InstanceConfig::usesWrapper(json.parent_path()), "the wrapper in ATLauncher");
    }
    require(change({}) && !fs::exists(copy) && InstanceConfig::readJson(json)["launcher"].dump() == R"({"postExitCommand":"D:/also gone.bat","wrapperCommand":"off"})",
            "uninstall turns the commands off again");
    ConfigFile::write(json, R"({"launcher":{"enableCommands":true,"wrapperCommand":"mine"}})");
    require(change(L"C:\\w") && !fs::exists(copy) && change({}) && InstanceConfig::readJson(json)["launcher"].dump() == R"({"enableCommands":true,"wrapperCommand":"mine"})",
            "no file from before for active commands");

    // The player turns the commands off after an installation, and installs again.
    const auto launcherOf = [&] { return InstanceConfig::readJson(json)["launcher"]; };
    ConfigFile::write(json, R"({"launcher":{"enableCommands":true,"wrapperCommand":"mine","postExitCommand":"x"}})");
    require(change(L"C:\\w"), "install with a wrapper command");
    auto off = InstanceConfig::readJson(json);
    off["launcher"]["enableCommands"] = false;
    ConfigFile::write(json, off.dump());
    require(change(L"C:\\w") && launcherOf()["wrapperCommand"] == "C:/w/toolscreen-wrapper.exe" && !launcherOf().contains("postExitCommand"), "the other commands stay off");
    require(change({}) && nlohmann::json::parse(launcherOf().dump()) == nlohmann::json::parse(R"({"enableCommands":false,"wrapperCommand":"mine","postExitCommand":"x"})"),
            "the wrapper command comes back, turned off");
    // The other way round: what the player has now counts, and not the copy from before.
    ConfigFile::write(json, R"({"launcher":{"enableCommands":false,"wrapperCommand":"old"}})");
    require(change(L"C:\\w") && fs::exists(copy), "install with commands that are turned off");
    ConfigFile::write(json, R"({"launcher":{"enableCommands":true,"wrapperCommand":"new"}})");
    require(change(L"C:\\w") && change({}) && launcherOf().dump() == R"({"enableCommands":true,"wrapperCommand":"new"})", "the newer command comes back");
    ConfigFile::write(json, R"({"launcher":{"enableCommands":false}})");
    require(change(L"C:\\w") && fs::exists(copy), "install again with commands that are turned off");
    ConfigFile::write(root / L"atl" / L"configs" / L"ATLauncher.json", R"({"enableCommands":true,"wrapperCommand":"g"})");
    ConfigFile::write(json, R"({"launcher":{}})");
    require(change(L"C:\\w") && change({}) && launcherOf().empty(), "the commands of the launcher stay on");
    ConfigFile::write(json, R"({"launcher":{}})");
    ConfigFile::write(copy, "not JSON");
    require(change({}) && !fs::exists(copy), "a file from before that cannot be read goes away too");
}

// What toolscreen-wrapper.exe does on Play, with real processes.
static void testBeforeLaunch(HDESK desktop, const std::wstring &desktopName, const fs::path &root) {
    HttpServer server;
    const std::string url = "http://127.0.0.1:" + std::to_string(server.port);
    const auto run = root / L"run", wrapper = run / L"wrapper", launch = wrapper / L"run" / L"4711", update = launch / L"update", output = run / L"output.txt";
    const auto one = makeInstaller(run / L"one.exe", "1.0", url + "/latest"), two = makeInstaller(run / L"two.exe", "2.0", url + "/latest");
    const auto instance = run / L"instances" / L"a", game = instance / L".minecraft", log = instance / LOG_FILE_NAME, text = instance / L"prelaunch.txt";
    fs::create_directories(game);
    fs::create_directories(update);
    ConfigFile::write(instance / L"instance.cfg", "[General]\r\n");
    for (const auto &folder : {launch, update}) {
        ConfigFile::write(wrapper / L"toolscreen-wrapper.exe", "old wrapper");
        fs::copy_file(one, folder / L"Toolscreen.exe");
        require(Program(folder / L"Toolscreen.exe", L"--install-files", game).wait() == 0, "install from the folder of a launch or of its update");
        fs::remove_all(folder == launch ? folder / L"Toolscreen.exe" : launch);
        requireWrapperFolder(wrapper, "1.0", one);
    }

    const auto helper = wrapper / L"Toolscreen.exe";
    const auto start = [&](const fs::path &folder, const std::wstring &more = L"") {
        return Program(helper, L"--before-launch 4711" + more, folder, desktopName, output).wait();
    };
    {
        const Variable off(L"TOOLSCREEN_NO_UPDATE", L"1");
        ConfigFile::write(text, "echo x>ran.txt\r\n");
        require(start(game) == 0 && fs::exists(instance / L"ran.txt"), "prelaunch.txt runs in the folder of the instance");
        const auto firstLog = contents(log);
        require(firstLog.find("started by the wrapper") < firstLog.find('\n') && firstLog.find("turned off") != std::string::npos, "the log says who started it");
        ConfigFile::write(text, "echo x>second.txt\r\nexit /b 9\r\necho x>never.txt\r\n");
        require(start(game) == 21 && fs::exists(instance / L"second.txt") && !fs::exists(instance / L"never.txt"), "a line that fails stops the launch");
        require(contents(log.wstring() + L".old") == firstLog && contents(output).find("line 2 failed") != std::string::npos, "the log of the last launch is kept");
        const auto other = run / L"instances" / L"b";
        fs::create_directories(other);
        ConfigFile::write(other / L"prelaunch.txt", "echo x>ran.txt\r\n");
        const Variable instDir(L"INST_DIR", other.wstring());
        require(start(game) == 0 && fs::exists(other / L"ran.txt") && fs::exists(other / LOG_FILE_NAME), "INST_DIR names the instance");
        const Variable missing(L"INST_DIR", (run / L"missing").wstring());
        require(start(game) == 21, "a folder that does not exist is not used");
        fs::remove(text);
    }
    {
        // Older versions read the file beside an instance named minecraft.
        const Variable off(L"TOOLSCREEN_NO_UPDATE", L"1");
        const auto named = run / L"named" / L"minecraft";
        const Variable instDir(L"INST_DIR", named.wstring());
        fs::create_directories(named / L".minecraft");
        ConfigFile::write(named / L"instance.cfg", "[General]\r\n");
        ConfigFile::write(run / L"named" / L"prelaunch.txt", "echo x>old.txt\r\n");
        require(start(named / L".minecraft") == 0 && fs::exists(run / L"named" / L"old.txt"), "the old prelaunch.txt runs with the wrapper too");
    }
    ConfigFile::write(wrapper / L"no-update-check", "");
    require(start(game) == 0 && contents(log).find("turned off") != std::string::npos, "no-update-check");
    fs::remove(wrapper / L"no-update-check");

    // A watcher that a setup with the old command left behind.
    fs::copy_file(one, instance / L"Toolscreen.exe");
    Program watcher(instance / L"Toolscreen.exe", L"--watcher", game);
    for (int i = 0; i < 200 && contents(log).find("Poll #1") == std::string::npos; ++i)
        Sleep(25);
    require(contents(log).find("Poll #1") != std::string::npos, "the old watcher waits");

    const auto download = contents(two);
    const auto answer = [&](size_t releaseSize, HttpResponse file) {
        const std::string release = R"({"tag_name":"v2.0","assets":[{"name":"Toolscreen-2.0-double-click-me-reduced-av-heuristics.exe","size":)" +
                                    std::to_string(releaseSize) + R"(,"browser_download_url":")" + url + R"(/any.exe"}]})";
        server.answer({{release, release.size()}, std::move(file)});
    };
    const auto click = [&](std::vector<std::wstring> buttons, const fs::path &folder, const std::wstring &more = L"") {
        DWORD exitCode = 0;
        withClicks(desktop, buttons, [&] { exitCode = start(folder, more); });
        return exitCode;
    };
    fs::create_directories(update);
    ConfigFile::write(update / L"Toolscreen.exe", "left over");
    answer(download.size(), {download, download.size()});
    require(click({L"Update"}, game) == 20, "an update is ready");
    require(watcher.wait() == 1, "the old watcher stops");
    const auto isReady = [&](const fs::path &folder) {
        return contents(folder / L"Toolscreen.exe") == download && std::distance(fs::directory_iterator(folder), fs::directory_iterator()) == 1;
    };
    require(isReady(update), "the download");
    {
        // Two launches at the same time, the second one without the number of a wrapper.
        const std::string release = R"({"tag_name":"v2.0","assets":[{"name":"any-reduced-av-heuristics.exe","size":)" + std::to_string(download.size()) +
                                    R"(,"browser_download_url":")" + url + R"(/any.exe"}]})";
        const HttpResponse question{release, release.size()}, file{download, download.size()};
        const auto other = run / L"instances" / L"c", otherLog = other / LOG_FILE_NAME;
        fs::create_directories(other);
        fs::remove(log);
        server.answer({question, question, file, file});
        Program first(helper, L"--before-launch 12", game, desktopName), second(helper, L"--before-launch 12x", other, desktopName);
        for (const auto &path : {log, otherLog})
            for (int i = 0; i < 400 && contents(path).find("Update available") == std::string::npos; ++i)
                Sleep(25);
        DWORD exitCodes[2]{};
        withClicks(desktop, {L"Update", L"Update"}, [&] { exitCodes[0] = first.wait(), exitCodes[1] = second.wait(); });
        const auto runs = wrapper / L"run", own = runs / std::to_wstring(GetProcessId(second.process));
        require(exitCodes[0] == 20 && exitCodes[1] == 20 && isReady(runs / L"12" / L"update") && isReady(own / L"update"), "each launch has its own download");
        fs::remove_all(runs / L"12");
        fs::remove_all(own);
    }
    {
        // The wrapper runs, and a game of another instance uses the DLL.
        Program running(wrapper / L"toolscreen-wrapper.exe", L"--sleep-test", game);
        HMODULE dll = LoadLibraryW((wrapper / L"x64" / L"Toolscreen.dll").c_str());
        const auto exitCode = Program(update / L"Toolscreen.exe", L"--install-files", game).wait();
        const bool stillRuns = running.wait(0) == 99;
        fs::remove_all(launch);
        FreeLibrary(dll);
        require(dll && exitCode == 0 && stillRuns, "install the update while its files are in use");
        requireWrapperFolder(wrapper, "2.0", two, 2);
    }
    HANDLE held = CreateFileW((wrapper / L"x64" / L"Toolscreen.dll").c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    fs::create_directories(update);
    fs::copy_file(one, update / L"Toolscreen.exe");
    const auto failed = Program(update / L"Toolscreen.exe", L"--install-files", game, {}, output).wait();
    CloseHandle(held);
    fs::remove_all(launch);
    require(failed == 1 && contents(output).find("Cannot replace Toolscreen.dll") != std::string::npos, "an update that fails says why");
    requireWrapperFolder(wrapper, "2.0", two);
    fs::copy_file(one, helper, fs::copy_options::overwrite_existing); // It looks for the update again.

    const auto isClean = [&] { return !fs::exists(update); };
    answer(download.size(), {download, download.size()});
    require(click({L"Not now"}, game) == 0 && isClean(), "the player does not want the update");
    Http::get(toWide(url)); // Takes the reply that was not used.
    answer(download.size(), {download.substr(0, 1000), download.size()});
    require(click({L"Update", L"OK"}, game) == 0 && isClean(), "a download that stops early");
    server.answer({{"no JSON", 7}});
    require(start(game) == 0 && isClean(), "an answer without a release");

    // Modrinth App does not wait forever.
    const auto profile = run / L"profiles" / L"m";
    fs::create_directories(profile);
    const std::string release = R"({"tag_name":"v2.0","assets":[]})";
    server.answer({{release, release.size()}});
    require(start(profile, L" --limits-test 400 20000 0") == 0 && contents(profile / LOG_FILE_NAME).find("declined") != std::string::npos, "the question answers itself");
    answer(download.size(), {"x", download.size(), true});
    const auto begin = GetTickCount64();
    require(click({L"Update"}, profile, L" --limits-test 20000 2500 0") == 0 && GetTickCount64() - begin < 8000 &&
                contents(profile / LOG_FILE_NAME).find("Modrinth App does not wait") != std::string::npos, "a slow download is given up");
    // The time of prelaunch.txt counts too, but it runs to its end.
    ConfigFile::write(profile / L"prelaunch.txt", "ping -n 3 127.0.0.1 >nul\r\necho x>slow.txt\r\n");
    for (const auto *limits : {L" --limits-test 20000 1000 0", L" --limits-test 20000 20000 19000"}) {
        fs::remove(profile / L"slow.txt");
        require(start(profile, limits) == 0 && fs::exists(profile / L"slow.txt") && contents(profile / LOG_FILE_NAME).find("prelaunch.txt took too long") != std::string::npos,
                "no update after a slow prelaunch.txt");
    }
}

// A watcher left over from a failed launch runs from the EXE that a reinstall has to replace.
static void testInstallReplacesWaitingWatcher(const fs::path &root, const std::wstring &desktopName) {
    const auto folder = root / L"reinstall";
    fs::create_directories(folder);
    // Without branding, the started EXEs use the default project name.
    const auto exe = folder / L"EasyInjectBundled.exe", installer = folder / L"installer.exe", log = folder / LOG_FILE_NAME;
    ConfigFile::write(folder / L"instance.json", "{}");
    fs::copy_file(getExePath(), exe);
    fs::copy_file(getExePath(), installer);
    std::ofstream(installer, std::ios::binary | std::ios::app) << "new version";
    fs::remove(log);
    HANDLE job = CreateJobObjectW(nullptr, nullptr); // The installer starts processes of its own.
    const auto start = [&](const fs::path &program, const wchar_t *argument, const fs::path &workingDir) {
        std::wstring command = L"\"" + program.wstring() + L"\" " + argument, desktop = desktopName;
        STARTUPINFOW startup{sizeof(startup)};
        startup.lpDesktop = desktop.data();
        PROCESS_INFORMATION process{};
        CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr,
                       workingDir.c_str(), &startup, &process);
        AssignProcessToJobObject(job, process.hProcess);
        ResumeThread(process.hThread);
        return process;
    };
    PROCESS_INFORMATION processes[] = {start(exe, L"--watcher", folder), {}};
    bool polled = false;
    for (int i = 0; i < 200 && !(polled = contents(log).find("Poll #1") != std::string::npos); ++i)
        Sleep(25);
    processes[1] = start(installer, L"--install-test", fs::temp_directory_path());
    const bool stopped = WaitForSingleObject(processes[0].hProcess, 5000) == WAIT_OBJECT_0;
    bool replaced = false;
    for (int i = 0; i < 200 && !(replaced = contents(exe) == contents(installer)); ++i)
        Sleep(25);
    TerminateJobObject(job, 0);
    CloseHandle(job);
    for (auto &process : processes) {
        WaitForSingleObject(process.hProcess, 10000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    require(polled && stopped && replaced, "the installer replaces the EXE of a waiting watcher");
}

static void dropDebugPrivilege() {
    HANDLE token = nullptr;
    TOKEN_PRIVILEGES privileges{1, {}};
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token) && LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &privileges.Privileges[0].Luid))
        AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr);
    if (token) CloseHandle(token);
}

int main() {
    dropDebugPrivilege();
    int argc = 0;
    auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    // The started installers do not close the launchers of the PC that runs this test.
    if (argc > 1)
        InstanceConfig::launcherImageNames = InstanceConfig::atLauncherImageNames = {L"no launcher.exe"};
    // Not _wgetenv, which would remember the variables from before the test sets its own.
    if (wchar_t launcher[MAX_PATH]; GetEnvironmentVariableW(L"EASYINJECT_TEST_LAUNCHER", launcher, MAX_PATH))
        InstanceConfig::launcherImageNames = {launcher};
    for (int i = 1; i + 1 < argc; ++i)
        if (_wcsicmp(argv[i], L"--open-launcher-test") == 0) {
            for (int n = 0; n < 6000 && !fs::exists(argv[i + 1]); ++n) Sleep(5);
            ACL nobody; // Does not stop a program with the debug privilege, which main gives up.
            InitializeAcl(&nobody, sizeof(nobody), ACL_REVISION);
            SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, &nobody, nullptr);
            Sleep(30000);
            return 0;
        }
    if (hasArg(argc, argv, L"--prelaunch-txt-test")) {
        bool result = runPrelaunchTxt(LauncherSupport::prelaunchFile(getExeDir()));
        LocalFree(argv);
        return result ? 0 : 1;
    }
    if (hasArg(argc, argv, L"--sleep-test")) {
        Sleep(30000);
        return 0;
    }
    if (hasArg(argc, argv, L"--dir")) { // The restarted launcher of testUninstallClosesLauncher.
        std::ofstream(fs::path(argv[argc - 1]) / L"restarted.txt", std::ios::binary | std::ios::app) << "started\n";
        return 0;
    }
    if (hasArg(argc, argv, L"--extract-test")) {
        loadBranding();
        return extractEmbeddedResourcesToPersistentDir("x64").paths.size() == 2 ? 0 : 1;
    }
    for (int i = 1; i + 3 < argc; ++i)
        if (_wcsicmp(argv[i], L"--limits-test") == 0)
            WrapperMode::modrinthLimits = {static_cast<UINT>(_wtoi(argv[i + 1])), static_cast<DWORD>(_wtoi(argv[i + 2])), static_cast<DWORD>(_wtoi(argv[i + 3]))};
    for (const auto *argument : {WATCHER_ARG, PRELAUNCH_ARG, BEFORE_LAUNCH_ARG, INSTALL_FILES_ARG, L"--install-test"})
        if (hasArg(argc, argv, argument))
            return installerEntryForTest(argc, argv);
    LocalFree(argv);
    auto root = fs::temp_directory_path() /
                (L"EasyInject native frontend \u914d\u7f6e " + std::to_wstring(GetCurrentProcessId()));
    HDESK original = GetThreadDesktop(GetCurrentThreadId());
    const std::wstring desktopName = L"EasyInject-frontend-" + std::to_wstring(GetCurrentProcessId());
    HDESK desktop = CreateDesktopW(desktopName.c_str(), nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    HANDLE finished = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::thread watchdog([&] {
        if (WaitForSingleObject(finished, 200000) == WAIT_TIMEOUT)
            TerminateProcess(GetCurrentProcess(), 2);
    });
    int exitCode = 0;
    try {
        require(desktop && SetThreadDesktop(desktop), "private desktop");
        g_projectName = "Toolscreen";
        g_version = "test";
        fs::create_directories(root);
        SetEnvironmentVariableW(L"EASYINJECT_TEST_PROFILE", (root / L"profile").c_str());
        for (const auto *name : {L"INST_ID", L"INST_DIR", L"THESEUS_CONFIG_DIR", L"APPDATA", L"LOCALAPPDATA", L"TOOLSCREEN_NO_UPDATE"})
            SetEnvironmentVariableW(name, nullptr); // They could name something of the PC that runs this test.
        auto child = root / L"prelaunch runner.exe";
        fs::copy_file(getExePath(), child);
        auto run = [&](const std::wstring &extraArguments = L"") {
            auto result =
                ProcessCapture::run(L"\"" + child.wstring() + L"\" --prelaunch-txt-test" + extraArguments, 10000);
            if (result.exitCode)
                std::cerr << result.output;
            return result.exitCode;
        };
        auto first = root / L"first marker.txt", second = root / L"second marker.txt";
        require(run() == 0, "missing prelaunch.txt is not an error");
        // A quoted script path plus arguments, real shell redirection, line order and instance cwd.
        ConfigFile::write(root / L"helper script.cmd", "@echo off\r\necho %1>\"first marker.txt\"\r\n");
        ConfigFile::write(root / L"prelaunch.txt",
                          "# comment\r\n; comment\r\n// comment\r\n\r\n\"" +
                              (root / L"helper script.cmd").u8string() + "\" \"a & b\"\r\n"
                          "if not exist \"first marker.txt\" exit /b 7\r\necho second>\"second marker.txt\"\r\n");
        require(run() == 0, "prelaunch.txt succeeds");
        require(contents(first).find("a & b") != std::string::npos && fs::exists(second),
                "prelaunch.txt runs every line in order");
        // Commands passed by the removed flags must never run. Hex is: echo unwanted>never.txt
        const std::wstring removedFlags[] = {
            L" --run-prelaunch-chain \"echo unwanted>never.txt\"",
            L" --run-prelaunch-chain-hex 6563686f20756e77616e7465643e6e657665722e747874"};
        for (const auto &flag : removedFlags) {
            fs::remove(second);
            require(run(flag) == 0 && fs::exists(second) && !fs::exists(root / L"never.txt"),
                    "removed flags are ignored and prelaunch.txt still runs");
        }
        ConfigFile::write(root / L"prelaunch.txt", "exit /b 9\r\necho unwanted>never.txt\r\n");
        require(run() == 1 && !fs::exists(root / L"never.txt"), "a failed line stops later lines");
        // Notepad and PowerShell 5.1 can save the file as UTF-8 with a byte order mark.
        const auto marker = root / L"marker \u914d.txt";
        const std::string bom = "\xEF\xBB\xBF", echo = "echo x>\"" + marker.filename().u8string() + "\"\r\n";
        for (const auto &text : {bom + "# comment\r\n" + echo, bom + echo, bom + "\r\n" + echo}) {
            fs::remove(marker);
            ConfigFile::write(root / L"prelaunch.txt", text);
            require(run() == 0 && fs::exists(marker), "prelaunch.txt with a byte order mark");
        }
        ConfigFile::write(root / L"prelaunch.txt", bom);
        require(run() == 0, "prelaunch.txt with only a byte order mark");
        if (GetACP() == 1252) {
            ConfigFile::write(root / L"prelaunch.txt", "echo x>\"caf\xE9.txt\"\r\n");
            require(run() == 0 && fs::exists(root / L"caf\u00e9.txt"), "prelaunch.txt in the ANSI code page");
        }
        {
            // An instance named minecraft used to read the file from its parent folder.
            const auto instance = root / L"named" / L"minecraft";
            fs::create_directories(instance);
            fs::copy_file(getExePath(), instance / L"runner.exe");
            ConfigFile::write(instance / L"instance.cfg", "[General]\r\n");
            ConfigFile::write(instance.parent_path() / L"prelaunch.txt", "echo x>old.txt\r\n");
            const auto start = [&] {
                return ProcessCapture::run(L"\"" + (instance / L"runner.exe").wstring() + L"\" --prelaunch-txt-test", 10000).exitCode;
            };
            require(start() == 0 && fs::exists(instance.parent_path() / L"old.txt"), "the old prelaunch.txt still runs");
            ConfigFile::write(instance / L"prelaunch.txt", "echo x>new.txt\r\n");
            fs::remove(instance.parent_path() / L"old.txt");
            require(start() == 0 && fs::exists(instance / L"new.txt") && !fs::exists(instance.parent_path() / L"old.txt"),
                    "the instance's own prelaunch.txt wins");
            fs::remove_all(instance.parent_path());
        }
        testGameFolderMatching(root);
        testUninstallClosesLauncher(desktop, root);
        testUninstallProblems(desktop, root);
        testUnknownLaunchers(root);
#if !defined(TEST_LITE_INSTALLER)
        testDefenderWindows(desktop);
        testPowerShellPaths();
#endif
#if !defined(TEST_LITE_INSTALLER) && !defined(EASYINJECT_REDUCED_AV_HEURISTICS)
        testLockedScript(root);
#endif
        testInstallerFolders(desktop, desktopName, root);
        testInstall(desktop, desktopName, root);
#if !defined(TEST_LITE_INSTALLER)
        testExclusionWithOpenLauncher(desktop, desktopName, root);
#endif
        testSettingsFiles(root);
        testBeforeLaunch(desktop, desktopName, root);
        testReplaceRunningExe(root);
        testUpdate(desktop);
        testWatcherInUnicodeFolder(root);
        testWatcherLetsTheInstanceBeMoved(root);
        testInstallReplacesWaitingWatcher(root, desktopName);
        fs::remove_all(root);
        std::cout << "PASS: prelaunch.txt processes, failure ordering, installation in every launcher, what the wrapper "
                     "starts, updates, watcher\n";
    } catch (const std::exception &e) {
        std::cerr << "FAIL: " << e.what() << "; fixtures at " << root.u8string() << '\n';
        exitCode = 1;
    }
    SetEvent(finished);
    watchdog.join();
    CloseHandle(finished);
    SetThreadDesktop(original);
    if (desktop)
        CloseDesktop(desktop);
    return exitCode;
}
