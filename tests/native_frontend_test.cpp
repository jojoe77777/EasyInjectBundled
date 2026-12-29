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
    ConfigFile::write(cfg, "[General]\r\nPreLaunchCommand=run\r\nOverrideCommands=true\r\n");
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
    const std::string installed = R"({"launcher":{"preLaunchCommand":"run"}})";
    ConfigFile::write(json, installed);
    ConfigFile::write(cfg, "[General]\r\nPreLaunchCommand=run\r\n");
    const auto names = InstanceConfig::atLauncherImageNames;
    InstanceConfig::atLauncherImageNames = {getExePath().filename().wstring()};
    withClicks(desktop, {L"Install", L"Install", L"Cancel"}, [&] {
        const auto result = InstanceConfig::installPreLaunchCommandJson(json, "new");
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
    const InstallerTexts::Exclusions exclusions{L"C:\\dlls", L"C:\\Toolscreen.exe"};
    const auto run = [&](std::vector<std::wstring> buttons, bool canAdd, bool isPresent) {
        int added = 0;
        bool result = false;
        withClicks(desktop, buttons, [&] {
            result = allowInDefender(brand(), exclusions, [&] { ++added; return canAdd; }, [&] { return isPresent; });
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

// The started installers create a DLL folder. These calls remove it only if it is empty.
static void removeEmptyDllFolder() {
    const auto profileFolder = getPreferredPersistentDllDir().parent_path().parent_path() / L"EasyInjectBundled";
    std::error_code ignored;
    fs::remove(profileFolder / L"dlls", ignored);
    fs::remove(profileFolder, ignored);
}

static DWORD runInstaller(HDESK desktop, const std::wstring &desktopName, const fs::path &folder,
                          const std::vector<std::wstring> &buttons) {
    const auto installer = folder / L"installer.exe";
    fs::create_directories(folder);
    fs::copy_file(getExePath(), installer, fs::copy_options::overwrite_existing);
    std::wstring command = L"\"" + installer.wstring() + L"\" --install-test", name = desktopName;
    STARTUPINFOW startup{sizeof(startup)};
    startup.lpDesktop = name.data();
    PROCESS_INFORMATION process{};
    require(CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process),
            "start the installer");
    DWORD exitCode = STILL_ACTIVE;
    const auto wait = [&] {
        if (WaitForSingleObject(process.hProcess, 15000) == WAIT_TIMEOUT) TerminateProcess(process.hProcess, 99);
        GetExitCodeProcess(process.hProcess, &exitCode);
    };
    withClicks(desktop, buttons, wait);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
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
#if defined(TEST_LITE_INSTALLER)
    // The other variants ask about Defender first.
    const auto at = root / L"at" / L"Minecraft", profile = root / L"named" / L"profiles" / L"minecraft";
    fs::create_directories(at);
    ConfigFile::write(at / L"instance.json", "{}");
    require(runInstaller(desktop, desktopName, at, {L"Done"}) == 0 && fs::exists(at / L"prelaunch.txt") &&
                contents(at / L"instance.json").find(R"(\"$INST_DIR/EasyInjectBundled.exe\" --prelaunch)") != std::string::npos,
            "install into an ATLauncher instance named Minecraft");
    fs::create_directories(profile);
    const auto database = root / L"named" / L"app.db";
    sqlite3 *db = nullptr;
    require(sqlite3_open(database.u8string().c_str(), &db) == SQLITE_OK &&
                sqlite3_exec(db, "CREATE TABLE profiles(path TEXT PRIMARY KEY,override_hook_pre_launch TEXT); INSERT INTO "
                                 "profiles VALUES('minecraft',NULL)", nullptr, nullptr, nullptr) == SQLITE_OK,
            "profile fixture");
    sqlite3_close(db);
    ConfigFile::write(profile.parent_path() / L"prelaunch.txt", "echo old");
    require(runInstaller(desktop, desktopName, profile, {L"Done"}) == 0, "install into a Modrinth profile named minecraft");
    require(!fs::exists(profile / L"prelaunch.txt"), "an empty prelaunch.txt would hide the one in the parent folder");
    {
        Modrinth::Database verify(database);
        Modrinth::Statement q(verify, "SELECT override_hook_pre_launch FROM profiles");
        require(q.row() && q.text(0) == "\"" + (profile / L"EasyInjectBundled.exe").u8string() + "\" --prelaunch",
                "hook of a Modrinth profile named minecraft");
    }
    removeEmptyDllFolder();
#endif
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
    removeEmptyDllFolder();
    require(polled && stopped && replaced, "the installer replaces the EXE of a waiting watcher");
}

int main() {
    int argc = 0;
    auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (hasArg(argc, argv, L"--prelaunch-txt-test")) {
        bool result = runInstancePrelaunchTxt();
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
    if (hasArg(argc, argv, WATCHER_ARG) || hasArg(argc, argv, L"--install-test"))
        return installerEntryForTest(argc, argv);
    LocalFree(argv);
    auto root = fs::temp_directory_path() /
                (L"EasyInject native frontend \u914d\u7f6e " + std::to_wstring(GetCurrentProcessId()));
    HDESK original = GetThreadDesktop(GetCurrentThreadId());
    const std::wstring desktopName = L"EasyInject-frontend-" + std::to_wstring(GetCurrentProcessId());
    HDESK desktop = CreateDesktopW(desktopName.c_str(), nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    HANDLE finished = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::thread watchdog([&] {
        if (WaitForSingleObject(finished, 60000) == WAIT_TIMEOUT)
            TerminateProcess(GetCurrentProcess(), 2);
    });
    int exitCode = 0;
    try {
        require(desktop && SetThreadDesktop(desktop), "private desktop");
        g_projectName = "Toolscreen";
        g_version = "test";
        fs::create_directories(root);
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
        auto cfg = root / L"instance.cfg";
        const std::string originalConfig = "[General]\r\nPreLaunchCommand=echo existing\r\n[UI]\r\nsentinel=yes\r\n";
        auto command = InstanceConfig::buildPreLaunchCommand("Toolscreen.exe");
        ConfigFile::write(cfg, originalConfig);
        require(InstanceConfig::installPreLaunchCommandCfg(cfg, command).success, "install over an existing command");
        auto installed = contents(cfg);
        require(installed == "[General]\r\nPreLaunchCommand=" + command +
                                 "\r\nOverrideCommands=true\r\n[UI]\r\nsentinel=yes\r\n",
                "existing command overwritten without a prompt, UI settings kept");
        ConfigFile::write(cfg, "[General]\r\nPreLaunchCommand=" + command +
                                   " --run-prelaunch-chain-hex 6563686f\r\nOverrideCommands=true\r\n[UI]\r\n"
                                   "sentinel=yes\r\n");
        require(InstanceConfig::installPreLaunchCommandCfg(cfg, command).success && contents(cfg) == installed,
                "reinstall removes a previously forwarded command");
        require(InstanceConfig::installPreLaunchCommandCfg(cfg, command).success && contents(cfg) == installed,
                "actual reinstall idempotence");
        // Actual Modrinth install and uninstall flow, including success/confirmation dialogs.
        auto instance = root / "profiles" / "game";
        fs::create_directories(instance);
        sqlite3 *db = nullptr;
        require(sqlite3_open((root / "app.db").u8string().c_str(), &db) == SQLITE_OK, "fixture database");
        require(sqlite3_exec(db,
                             "CREATE TABLE profiles(path TEXT PRIMARY KEY,override_hook_pre_launch TEXT); INSERT INTO "
                             "profiles VALUES('game','echo existing');",
                             nullptr, nullptr, nullptr) == SQLITE_OK,
                "fixture schema");
        sqlite3_close(db);
        withClicks(desktop, {L"Done"}, [&] {
            require(installModrinth(instance, instance / L"Toolscreen.exe") == 0, "Modrinth install frontend");
        });
        {
            Modrinth::Database verify(root / "app.db");
            Modrinth::Statement q(verify, "SELECT override_hook_pre_launch FROM profiles");
            require(q.row() && q.text(0) == "\"" + (instance / L"Toolscreen.exe").u8string() + "\" --prelaunch",
                    "absolute native Modrinth hook");
        }
        withClicks(desktop, {L"Uninstall", L"Uninstall", L"Done"}, [&] {
            require(installModrinth(instance, instance / L"Toolscreen.exe") == 0, "Modrinth uninstall frontend");
        });
        {
            Modrinth::Database verify(root / "app.db");
            Modrinth::Statement q(verify, "SELECT override_hook_pre_launch IS NULL FROM profiles");
            require(q.row() && q.text(0) == "1", "uninstall clears hook");
        }
        // Modrinth 0.17.3 uses the current schema without expanding $INST_DIR. Later versions expand it, and the
        // hook then survives a moved app directory.
        auto modern = root / "modern", modernInstance = modern / "profiles" / "game";
        fs::create_directories(modernInstance / "minecraft");
        require(sqlite3_open((modern / "app.db").u8string().c_str(), &db) == SQLITE_OK, "current fixture database");
        require(sqlite3_exec(db,
                             "CREATE TABLE instances(id TEXT PRIMARY KEY,path TEXT); CREATE TABLE "
                             "instance_launch_overrides(instance_id TEXT PRIMARY KEY,overrides BLOB); INSERT INTO "
                             "instances VALUES('id1','game'); CREATE TABLE _sqlx_migrations(version BIGINT PRIMARY KEY);",
                             nullptr, nullptr, nullptr) == SQLITE_OK,
                "current fixture schema");
        sqlite3_close(db);
        const struct {
            const char *migration;
            fs::path folder;
            std::string expected;
        } hooks[] = {{"20260723120000", modernInstance, (modernInstance / L"Toolscreen.exe").u8string()},
                     {"20260805120000", modernInstance, "$INST_DIR/Toolscreen.exe"},
                     {"20260811120000", modernInstance / "minecraft", "$INST_DIR/minecraft/Toolscreen.exe"}};
        for (const auto &[migration, folder, expected] : hooks) {
            Modrinth::Database(modern / "app.db", true)
                .exec(("INSERT INTO _sqlx_migrations VALUES(" + std::string(migration) + ")").c_str());
            withClicks(desktop, {L"Done"}, [&, exe = folder / L"Toolscreen.exe"] {
                require(installModrinth(modernInstance, exe) == 0, "current Modrinth install");
            });
            Modrinth::Database verify(modern / "app.db");
            Modrinth::Statement q(verify, "SELECT json_extract(overrides,'$.hooks.pre_launch') FROM instance_launch_overrides");
            require(q.row() && q.text(0) == "\"" + expected + "\" --prelaunch", "current Modrinth hook");
        }
        testGameFolderMatching(root);
        testUninstallClosesLauncher(desktop, root);
        testUninstallProblems(desktop, root);
#if !defined(TEST_LITE_INSTALLER)
        testDefenderWindows(desktop);
        testPowerShellPaths();
#endif
#if !defined(TEST_LITE_INSTALLER) && !defined(EASYINJECT_REDUCED_AV_HEURISTICS)
        testLockedScript(root);
#endif
        testInstallerFolders(desktop, desktopName, root);
        testReplaceRunningExe(root);
        testUpdate(desktop);
        testWatcherInUnicodeFolder(root);
        testWatcherLetsTheInstanceBeMoved(root);
        testInstallReplacesWaitingWatcher(root, desktopName);
        fs::remove_all(root);
        std::cout << "PASS: prelaunch.txt processes, failure ordering, command overwrite/reinstall, Modrinth "
                     "install/uninstall UI\n";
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
