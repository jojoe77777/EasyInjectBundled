// Exercise the actual installer dialog code, without packaged DLL resources.
#define wmain installerEntryForTest
#define wWinMain installerWindowsEntryForTest
#if defined(TEST_LITE_INSTALLER)
#include "../exe-lite/src/main.cpp"
#else
#include "../exe/src/main.cpp"
#endif
#undef wmain
#undef wWinMain

using InstallerWindow::Content;
using InstallerWindow::Look;
using Kind = InstallerWindow::Block::Kind;

static HWND waitForWindow(const std::wstring& title) {
    HWND window = nullptr;
    // IsWindowVisible also considers ancestors on the SSH service's
    // hidden window station. Wait for ShowWindow's own style instead.
    for (int i = 0; i < 200 && !(window && (GetWindowLongPtrW(window, GWL_STYLE) & WS_VISIBLE)); ++i) {
        Sleep(25);
        window = FindWindowW(nullptr, title.c_str());
    }
    return window;
}

// Moves the focus from the default button with Tab, switches to another window and back, then presses Enter.
static bool testEnterUsesFocusedButton(HDESK desktop) {
    bool outlined = false, hiddenAtFirst = false;
    std::thread keyboard([&] {
        if (!SetThreadDesktop(desktop)) return;
        const HWND window = waitForWindow(L"EasyInject keyboard test");
        const HWND first = FindWindowExW(window, nullptr, L"Button", L"First");
        const HWND second = FindWindowExW(window, nullptr, L"Button", L"Second");
        const DWORD thread = GetWindowThreadProcessId(window, nullptr);
        const auto focused = [thread] {
            GUITHREADINFO info{sizeof(info)};
            GetGUIThreadInfo(thread, &info);
            return info.hwndFocus;
        };
        const auto waitForFocus = [&](HWND button) {
            for (int i = 0; i < 200 && focused() != button; ++i) Sleep(25);
            return focused() == button;
        };
        const auto focusHidden = [](HWND button) { return (SendMessageW(button, WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS) != 0; };
        if (!waitForFocus(first)) std::cerr << "FAIL: the default button does not have the focus\n";
        hiddenAtFirst = focusHidden(first);
        PostMessageW(first, WM_KEYDOWN, VK_TAB, 0);
        if (!waitForFocus(second)) std::cerr << "FAIL: Tab does not move the focus\n";
        outlined = !focusHidden(second);
        SendMessageW(window, WM_ACTIVATE, WA_INACTIVE, 0);
        SendMessageW(window, WM_ACTIVATE, WA_ACTIVE, 0);
        PostMessageW(focused(), WM_KEYDOWN, VK_RETURN, 0);
    });
    const int result = InstallerWindow::show({L"EasyInject keyboard test", InstallerWindow::Icon::Info, L"Test",
        {{Kind::Text, {{L"Keyboard"}}}}, {{IDYES, L"First", Look::Go}, {IDNO, L"Second", Look::Link}}, IDYES, IDCANCEL});
    keyboard.join();
    if (result != IDNO || !hiddenAtFirst || !outlined)
        std::cerr << "FAIL: Enter gave " << result << ", outline hidden at first " << hiddenAtFirst << ", outlined " << outlined << '\n';
    return result == IDNO && hiddenAtFirst && outlined;
}

// The window has to answer while the work runs, and nothing can close it before the work is done.
static bool testProgressWindow(HDESK desktop) {
    bool answered = false, stayed = false, passedOn = false;
    std::wstring text;
    Content content{L"EasyInject progress test", InstallerWindow::Icon::Down, L"Test", {{Kind::Progress}, {Kind::ProgressText}}, {}};
    content.progressText = [](uint64_t done, uint64_t total) { return std::to_wstring(done) + L" of " + std::to_wstring(total); };
    try {
        InstallerWindow::showWhile(content, [&](const InstallerWindow::Report& report) {
            if (!SetThreadDesktop(desktop)) return;
            report(1, 4);
            const HWND window = waitForWindow(content.caption);
            const HWND label = FindWindowExW(window, nullptr, L"Static", nullptr);
            for (int i = 0; i < 200 && text.find(L"1 of 4") == std::wstring::npos; ++i) {
                Sleep(25);
                wchar_t buffer[100]{};
                DWORD_PTR length = 0;
                answered = SendMessageTimeoutW(label, WM_GETTEXT, 100, reinterpret_cast<LPARAM>(buffer), SMTO_ABORTIFHUNG, 5000, &length) != 0;
                text = buffer;
            }
            SendMessageW(window, WM_CLOSE, 0, 0);
            PostMessageW(window, WM_KEYDOWN, VK_ESCAPE, 0);
            Sleep(100);
            stayed = IsWindow(window) != 0;
            throw std::runtime_error("from the work");
        });
    } catch (const std::runtime_error& error) {
        passedOn = std::string(error.what()) == "from the work";
    }
    const bool passed = answered && stayed && passedOn && text == L"Test\n1 of 4";
    if (!passed) std::cerr << "FAIL: progress window: answered " << answered << ", stayed " << stayed << ", error passed on " << passedOn << '\n';
    return passed;
}

int main() {
    // A separate desktop keeps these automated dialogs off the user's screen.
    HDESK original = GetThreadDesktop(GetCurrentThreadId());
    std::wstring name = L"EasyInject-dialog-test-" + std::to_wstring(GetCurrentProcessId());
    HDESK desktop = CreateDesktopW(name.c_str(), nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    if (!desktop || !SetThreadDesktop(desktop)) return 1;
    HANDLE finished = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    std::thread watchdog([finished] {
        if (WaitForSingleObject(finished, 90000) == WAIT_TIMEOUT) {
            std::cerr << "FAIL: dialog message loop did not return after cross-thread close\n";
            TerminateProcess(GetCurrentProcess(), 2);
        }
    });
    bool passed = true;
    for (int i = 0; i < 2; ++i) {
        std::wstring title = L"EasyInject dialog regression " + std::to_wstring(i);
        bool clicked = false;
        std::thread automation([&] {
            if (!SetThreadDesktop(desktop)) {
                std::cerr << "FAIL: automation desktop switch: " << GetLastError() << '\n';
                return;
            }
            for (int attempt = 0; attempt < 1200; ++attempt) {
                HWND window = FindWindowW(nullptr, title.c_str());
                HWND button = window ? FindWindowExW(window, nullptr, L"Button", L"Done") : nullptr;
                if (attempt == 100) std::cerr << "Waiting for dialog " << i << ": window=" << window << " button=" << button << '\n';
                if (button && (GetWindowLongPtrW(window, GWL_STYLE) & WS_VISIBLE)) {
                    std::cerr << "Found dialog " << i << "; sending BM_CLICK\n";
                    DWORD_PTR result;
                    clicked = SendMessageTimeoutW(button, BM_CLICK, 0, 0, SMTO_ABORTIFHUNG, 5000, &result) != 0;
                    return;
                }
                Sleep(50);
            }
            std::cerr << "FAIL: automation could not find the dialog button\n";
        });
        std::cerr << "Opening dialog " << i << '\n';
        const int result = InstallerWindow::show({title, InstallerWindow::Icon::Info, L"Test",
            {{Kind::Text, {{L"Cross-thread close regression"}}}}, {{IDOK, L"Done", Look::Go}}, IDOK, IDCANCEL});
        automation.join();
        std::cerr << "Dialog " << i << " returned " << result << "; click=" << clicked << '\n';
        passed = passed && clicked && result == IDOK;
    }
    passed = testEnterUsesFocusedButton(desktop) && passed;
    passed = testProgressWindow(desktop) && passed;
    SetEvent(finished); watchdog.join(); CloseHandle(finished);
    SetThreadDesktop(original); CloseDesktop(desktop);
    std::cout << (passed ? "PASS: two sequential installer dialogs closed by cross-thread BM_CLICK, Enter clicks the focused button, the progress window answers\n" : "FAIL: dialog result\n");
    return passed ? 0 : 1;
}
