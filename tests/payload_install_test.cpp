#define NOMINMAX
#include "../common/payload_install.h"
#include "../common/watcher_process.h"
#include <algorithm>
#include <atomic>
#include <iostream>
#include <iterator>
#include <set>
#include <thread>

namespace fs = std::filesystem;
static void require(bool pass, const char* message) { if (!pass) throw std::runtime_error(message); }

static std::vector<uint8_t> read(const fs::path& path) {
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

static void requireInstalled(const PayloadInstall::Result& result, const fs::path& directory,
                             const std::vector<PayloadInstall::File>& files) {
    require(result.directory == directory, "unexpected payload directory");
    require(result.installed.size() == files.size(), "a payload file is missing");
    for (size_t i = 0; i < files.size(); ++i)
        require(result.installed[i] == directory / files[i].name && read(result.installed[i]) == files[i].data,
                "a payload file has the wrong contents");
}

static void testPayloads(const fs::path& root) {
    wchar_t system[MAX_PATH];
    GetSystemDirectoryW(system, MAX_PATH);
    const auto dll = read(fs::path(system) / L"version.dll");
    auto newerDll = dll;
    newerDll.push_back(0);
    const std::vector<PayloadInstall::File> current{{L"layer.json", {'{', '}'}}, {L"payload.dll", dll}};
    const std::vector<PayloadInstall::File> newer{{L"layer.json", {'[', ']'}}, {L"payload.dll", newerDll}};
    const auto shared = root / L"\u65e5\u672c\u8a9e dlls";

    requireInstalled(PayloadInstall::install(shared, newer), shared, newer);
    requireInstalled(PayloadInstall::install(shared, current), shared, current);
    require(std::distance(fs::directory_iterator(shared), fs::directory_iterator{}) == 2, "temporary file leaked");

    HMODULE loaded = LoadLibraryW((shared / L"payload.dll").c_str());
    require(loaded != nullptr, "could not load the payload DLL");
    const auto same = PayloadInstall::install(shared, current);
    requireInstalled(same, shared, current);
    require(same.errors.empty(), "a loaded matching DLL reported an error");
    const auto other = PayloadInstall::install(shared, newer);
    require(other.directory.parent_path() == shared, "a different build replaced a loaded DLL");
    requireInstalled(other, other.directory, newer);
    require(read(shared / L"layer.json") == current[0].data, "a locked DLL left a mix of two builds");
    requireInstalled(PayloadInstall::install(shared, newer), other.directory, newer);
    FreeLibrary(loaded);
    requireInstalled(PayloadInstall::install(shared, newer), shared, newer);
}

static void testExtractionErrors(const fs::path& root) {
    const auto shared = root / L"blocked";
    const std::vector<PayloadInstall::File> files{{L"good.dll", {1}}, {L"bad.dll", {2}}};
    // A folder with the name of the file cannot be replaced.
    fs::create_directories(shared / L"bad.dll");
    fs::create_directories(shared / PayloadInstall::buildDirectoryName(files) / L"bad.dll");
    const auto result = PayloadInstall::install(shared, files);
    require(result.installed.size() == 1 && result.installed[0].filename() == L"good.dll", "a blocked file was reported as installed");
    require(result.errors.size() == 2 && result.errors[1] == "Failed to extract bad.dll: Windows error 5",
            "the message does not name the file and the Windows error");
}

static void testWaitUntilLoadable(const fs::path& root) {
    const auto file = root / L"held.dll";
    std::ofstream(file) << "x";
    const auto start = GetTickCount64();
    require(PayloadInstall::waitUntilLoadable(root / L"missing.dll", start + 5000) == ERROR_FILE_NOT_FOUND, "a missing file has no error");
    const auto hold = [&] { return CreateFileW(file.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr); };
    HANDLE held = hold();
    require(PayloadInstall::waitUntilLoadable(file, GetTickCount64() + 200) == ERROR_SHARING_VIOLATION, "a held file can be loaded");
    std::thread release([&] { Sleep(300); CloseHandle(held); });
    const auto error = PayloadInstall::waitUntilLoadable(file, GetTickCount64() + 5000);
    release.join();
    require(error == ERROR_SUCCESS && GetTickCount64() - start < 4000, "a file that was released is not used");
}

// Opens every new file for a moment, as a virus scanner does, without letting others rename it.
static void testScannedPayloads(const fs::path& root, int holdMs, int attempt = 1) {
    const auto shared = root / (L"scanned " + std::to_wstring(holdMs) + L" " + std::to_wstring(attempt));
    fs::create_directories(shared);
    std::atomic<bool> started = false, done = false;
    std::atomic<int> held = 0;
    std::thread scanner([&] {
        std::set<std::wstring> seen;
        std::vector<std::pair<HANDLE, ULONGLONG>> open;
        const auto closeUntil = [&](ULONGLONG now) {
            open.erase(std::remove_if(open.begin(), open.end(), [&](const auto& file) { return file.second <= now && CloseHandle(file.first); }), open.end());
        };
        for (; !done; started = true) {
            std::error_code error;
            for (fs::recursive_directory_iterator it(shared, error), end; !error && it != end; it.increment(error)) {
                if (it->path().extension() != L".tmp" || seen.count(it->path().wstring())) continue;
                HANDLE file = CreateFileW(it->path().c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
                if (file == INVALID_HANDLE_VALUE) continue;
                seen.insert(it->path().wstring());
                ++held;
                open.emplace_back(file, GetTickCount64() + holdMs);
            }
            closeUntil(GetTickCount64());
        }
        closeUntil(~0ull);
    });
    const std::vector<PayloadInstall::File> files{{L"layer.json", {'{', '}'}}, {L"payload.dll", std::vector<uint8_t>(8 << 20)}};
    while (!started) Sleep(1);
    const auto result = PayloadInstall::install(shared, files);
    done = true;
    scanner.join();
    requireInstalled(result, result.directory, files);
    // On a busy PC the files can be written while the scanner thread does not run.
    if (held == 0 && attempt < 30) return testScannedPayloads(root, holdMs, attempt + 1);
    require(held > 0, "no new file was opened");
    // A program that keeps the files open for longer than the retries leaves only the directory of this build.
    require(holdMs > 1000 ? result.directory.parent_path() == shared : result.directory == shared, "unexpected directory for scanned files");
}

// Runs this program as a pre-launch command and reads its output to the end, as ATLauncher does.
static void testWatcherReleasesPipe(const fs::path& root, const std::wstring& self) {
    SECURITY_ATTRIBUTES inheritable{sizeof(inheritable), nullptr, TRUE};
    HANDLE readPipe = nullptr, writePipe = nullptr;
    require(CreatePipe(&readPipe, &writePipe, &inheritable, 0), "CreatePipe failed");
    SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW startup{sizeof(startup)};
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = writePipe;
    startup.hStdError = writePipe;
    PROCESS_INFORMATION process{};
    std::wstring command = L"\"" + self + L"\" --launcher";
    const auto start = GetTickCount64();
    require(CreateProcessW(nullptr, command.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, root.c_str(),
                           &startup, &process), "could not start the launcher stand-in");
    CloseHandle(writePipe);
    std::string output;
    char buffer[256];
    DWORD count = 0;
    while (ReadFile(readPipe, buffer, sizeof(buffer), &count, nullptr) && count) output.append(buffer, count);
    const auto elapsed = GetTickCount64() - start;
    CloseHandle(readPipe);
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    require(output.find("launcher done") != std::string::npos, "the launcher output is missing");
    require(elapsed < 4000, "the watcher kept the launcher's output pipe open");

    const auto log = root / L"watcher-stdio.log";
    std::vector<uint8_t> text;
    for (int i = 0; i < 100 && text.empty(); ++i) {
        Sleep(100);
        text = read(log);
    }
    require(std::string(text.begin(), text.end()).find("watcher output") != std::string::npos,
            "the watcher output did not reach its log");
}

int wmain(int argc, wchar_t** argv) {
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    const std::wstring mode = argc > 1 ? argv[1] : L"";
    if (mode == L"--watcher") {
        std::cout << "watcher output" << std::endl;
        Sleep(8000);
        return 0;
    }
    if (mode == L"--launcher") {
        const auto directory = fs::current_path();
        if (!WatcherProcess::spawn(L"\"" + std::wstring(self) + L"\" --watcher", directory, directory / L"watcher-stdio.log")) return 1;
        std::cout << "launcher done" << std::endl;
        return 0;
    }
    const auto root = fs::temp_directory_path() / (L"EasyInject payload tests " + std::to_wstring(GetCurrentProcessId()));
    int status = 0;
    try {
        fs::create_directories(root);
        testPayloads(root);
        testExtractionErrors(root);
        testWaitUntilLoadable(root);
        testScannedPayloads(root, 200);
        testScannedPayloads(root, 8000);
        testWatcherReleasesPipe(root, self);
        std::cout << "PASS: shared payload directory, loaded DLLs, watcher output handles\n";
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        status = 1;
    }
    // The watcher stand-in holds its log and working directory until it exits.
    std::error_code ignored;
    for (int i = 0; i < 100 && fs::exists(root, ignored); ++i) {
        fs::remove_all(root, ignored);
        if (fs::exists(root, ignored)) Sleep(100);
    }
    return status;
}
