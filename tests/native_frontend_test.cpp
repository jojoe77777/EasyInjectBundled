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

static void require(bool value, const char *message) {
    if (!value)
        throw std::runtime_error(message);
}
static std::string contents(const fs::path &file) {
    std::ifstream in(file, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), {});
}

template <class F> static void withClicks(HDESK desktop, const std::vector<std::wstring> &buttons, F operation) {
    bool clicked = true;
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

int main() {
    int argc = 0;
    auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (hasArg(argc, argv, L"--prelaunch-txt-test")) {
        bool result = runInstancePrelaunchTxt();
        LocalFree(argv);
        return result ? 0 : 1;
    }
    LocalFree(argv);
    auto root = fs::temp_directory_path() /
                (L"EasyInject native frontend \u914d\u7f6e " + std::to_wstring(GetCurrentProcessId()));
    HDESK original = GetThreadDesktop(GetCurrentThreadId());
    HDESK desktop = CreateDesktopW((L"EasyInject-frontend-" + std::to_wstring(GetCurrentProcessId())).c_str(), nullptr,
                                   nullptr, 0, GENERIC_ALL, nullptr);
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
