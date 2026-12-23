// Exercise the remote LoadLibraryW lookup the installer uses for a JVM of another architecture.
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

// Loads a DLL that works, one that Windows rejects, and one that has not finished loading.
static void testInjectDll(HANDLE process, DWORD id, const std::filesystem::path &root) {
    wchar_t system[MAX_PATH];
    GetSystemDirectoryW(system, MAX_PATH);
    const auto good = DllInjector::injectDll(id, fs::path(system) / L"winmm.dll");
    require(good.success && DllInjector::findRemoteModule(process, L"winmm.dll") != 0, "a loaded DLL is a success");
    const auto broken = root / L"broken.dll";
    std::ofstream(broken) << "not a DLL";
    const auto bad = DllInjector::injectDll(id, broken);
    require(!bad.success && bad.error.find("LoadLibraryW failed") == 0, "a DLL that does not load is a failure");

    HANDLE thread = CreateRemoteThread(process, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "ExitThread")), nullptr, CREATE_SUSPENDED, nullptr);
    require(thread != nullptr, "create a suspended thread");
    bool finished = true;
    const auto pending = DllInjector::waitForLoad(process, thread, L"winmm.dll", 50, finished);
    require(!pending.success && !finished, "a slow load keeps its path");
    ResumeThread(thread);
    // Exit code 0 also happens when only the high half of the module address is set.
    const auto zero = DllInjector::waitForLoad(process, thread, L"winmm.dll", 10000, finished);
    require(zero.success && finished, "a loaded module counts whatever the exit code is");
    CloseHandle(thread);
}

static void testSecondAttempt(HANDLE process, DWORD id, const std::filesystem::path &root) {
    const auto log = root / L"attempts.log", dll = root / L"held.dll";
    wchar_t system[MAX_PATH];
    GetSystemDirectoryW(system, MAX_PATH);
    fs::copy_file(fs::path(system) / L"version.dll", dll);
    initLogging(log, false);
    const auto start = GetTickCount64();
    const auto broken = loadIntoGame(id, root / L"broken.dll");
    require(!broken.success && broken.canRetry && !broken.gameExited && GetTickCount64() - start < 2000, "a broken DLL fails without a long wait");
    const auto hold = [&] { return CreateFileW(dll.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr); };
    HANDLE held = hold();
    const auto blocked = loadIntoGame(id, dll);
    require(!blocked.success && blocked.error.find("Windows error 32") != std::string::npos, "the log says that the file is in use");
    std::thread release([&] { Sleep(500); CloseHandle(held); });
    const auto loaded = loadIntoGame(id, dll);
    release.join();
    require(loaded.success && DllInjector::findRemoteModule(process, L"held.dll") != 0, "a DLL that was in use for a moment is loaded");
    closeLogging();
    std::ifstream file(log);
    const std::string text(std::istreambuf_iterator<char>(file), {});
    require(text.find("First attempt failed: broken.dll") != std::string::npos, "the second attempt is logged");
}

// Must be the last test, because it ends the process.
static void testExitDuringLoad(HANDLE process) {
    HANDLE thread = CreateRemoteThread(process, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "ExitThread")), nullptr, CREATE_SUSPENDED, nullptr);
    require(thread != nullptr, "create a suspended thread");
    TerminateProcess(process, 0xC0000005);
    bool finished = false;
    const auto result = DllInjector::waitForLoad(process, thread, L"winmm.dll", 10000, finished);
    CloseHandle(thread);
    require(!result.success && result.gameExited && !result.canRetry && result.error.find("0xC0000005") != std::string::npos,
            "a game that exits during the load is not a success");
}

// ping.exe stands in for java.exe: it runs from the given folder and never loads jvm.dll.
static void testJavaShim(const std::filesystem::path &root) {
    wchar_t system[MAX_PATH];
    GetSystemDirectoryW(system, MAX_PATH);
    const wchar_t *folders[] = {L"javapath", L"bin", L"java8path"};
    PROCESS_INFORMATION processes[3]{};
    bool pending[3]{};
    for (int i = 0; i < 3; ++i) {
        fs::create_directories(root / folders[i]);
        const auto exe = root / folders[i] / L"javaw.exe";
        fs::copy_file(fs::path(system) / L"ping.exe", exe);
        std::wstring command = L"\"" + exe.wstring() + L"\" -n 30 127.0.0.1";
        STARTUPINFOW startup{sizeof(startup)};
        CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &processes[i]);
        pending[i] = DllInjector::isPendingJavaShim(processes[i].dwProcessId);
    }
    Sleep(3100);
    const bool later = DllInjector::isPendingJavaShim(processes[0].dwProcessId);
    const bool running = WaitForSingleObject(processes[0].hProcess, 0) == WAIT_TIMEOUT;
    for (auto &process : processes) {
        TerminateProcess(process.hProcess, 0);
        WaitForSingleObject(process.hProcess, 10000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    require(running && pending[0] && !later, "the javapath java.exe gets a moment to start the JVM");
    require(!pending[1], "a java.exe in another folder does not wait");
    require(pending[2], "the java8path java.exe gets the same moment");
}

int main() {
    const auto root = fs::temp_directory_path() / (L"EasyInject injection " + std::to_wstring(GetCurrentProcessId()));
    fs::create_directories(root);
    wchar_t command[] = L"cmd.exe /c ping -n 30 127.0.0.1";
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION child{};
    SetErrorMode(SEM_FAILCRITICALERRORS); // As in the JVM. The child inherits it, so a broken DLL shows no message box.
    if (!CreateProcessW(nullptr, command, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &child)) {
        std::cerr << "CreateProcessW failed: " << GetLastError() << "\n";
        return 1;
    }
    int status = 0;
    try {
        HANDLE process = child.hProcess;
        ULONG_PTR kernel32 = 0;
        for (int i = 0; i < 200 && !kernel32; ++i) {
            kernel32 = DllInjector::findRemoteModule(process, L"kernel32.dll");
            if (!kernel32)
                Sleep(25);
        }
        require(kernel32 == reinterpret_cast<ULONG_PTR>(GetModuleHandleW(L"kernel32.dll")),
                "the remote kernel32 base differs from ours");

        require(DllInjector::getProcessMachine(process) == DllInjector::currentProcessMachine(),
                "the child reports a different machine type");
        require(DllInjector::readRemoteImageMachine(process) == DllInjector::currentProcessMachine(),
                "the child's image header reports a different machine type");
        require(DllInjector::getPayloadArchitecture(child.dwProcessId) ==
                    (DllInjector::currentProcessMachine() == IMAGE_FILE_MACHINE_ARM64 ? "arm64" : "x64"),
                "the child maps to the wrong payload architecture");

        HMODULE localKernel32 = GetModuleHandleW(L"kernel32.dll");
        const ULONG_PTR loadLibrary = DllInjector::findRemoteLoadLibraryW(process);
        require(loadLibrary == reinterpret_cast<ULONG_PTR>(GetProcAddress(localKernel32, "LoadLibraryW")),
                "the remote LoadLibraryW differs from ours");
        // kernel32 forwards HeapAlloc to ntdll.
        require(DllInjector::findRemoteExport(process, kernel32, "HeapAlloc") ==
                    reinterpret_cast<ULONG_PTR>(GetProcAddress(localKernel32, "HeapAlloc")),
                "the forwarded HeapAlloc export differs from ours");
        require(DllInjector::findRemoteExport(process, kernel32, "NoSuchExportForToolscreen") == 0,
                "a missing export resolved");

        require(DllInjector::findRemoteModule(process, L"version.dll") == 0, "the child already has version.dll");
        const std::wstring library = L"version.dll";
        const SIZE_T bytes = (library.size() + 1) * sizeof(wchar_t);
        LPVOID remote = VirtualAllocEx(process, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        require(remote && WriteProcessMemory(process, remote, library.c_str(), bytes, nullptr),
                "could not write the library name");
        HANDLE thread = CreateRemoteThread(process, nullptr, 0, reinterpret_cast<LPTHREAD_START_ROUTINE>(loadLibrary),
                                           remote, 0, nullptr);
        require(thread != nullptr, "CreateRemoteThread failed");
        WaitForSingleObject(thread, 10000);
        CloseHandle(thread);
        VirtualFreeEx(process, remote, 0, MEM_RELEASE);
        require(DllInjector::findRemoteModule(process, L"version.dll") != 0,
                "the remote LoadLibraryW did not load version.dll");
        testInjectDll(process, child.dwProcessId, root);
        testSecondAttempt(process, child.dwProcessId, root);
        testJavaShim(root);
        testExitDuringLoad(process);
        std::cout << "remote injection lookup, load results and javapath check passed\n";
    } catch (const std::exception &error) {
        std::cerr << error.what() << "\n";
        status = 1;
    }
    TerminateProcess(child.hProcess, 0);
    WaitForSingleObject(child.hProcess, 10000);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    std::error_code ignored;
    fs::remove_all(root, ignored);
    return status;
}
