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

// Moves the focus from the default button with Tab, switches to another window and back, then presses Enter.
static bool testEnterUsesFocusedButton(HDESK desktop) {
    bool outlined = false, hiddenAtFirst = false;
    std::thread keyboard([&] {
        if (!SetThreadDesktop(desktop)) return;
        HWND window = nullptr;
        for (int i = 0; i < 200 && !(window && (GetWindowLongPtrW(window, GWL_STYLE) & WS_VISIBLE)); ++i) {
            Sleep(25);
            window = FindWindowW(nullptr, L"EasyInject keyboard test");
        }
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
    const int result = Ui::showDialog(L"EasyInject keyboard test", L"Keyboard", Ui::DialogTone::Warning,
        {{IDYES, L"First", true}, {IDNO, L"Second"}}, IDCANCEL, false, L"Test", 520);
    keyboard.join();
    if (result != IDNO || !hiddenAtFirst || !outlined)
        std::cerr << "FAIL: Enter gave " << result << ", outline hidden at first " << hiddenAtFirst << ", outlined " << outlined << '\n';
    return result == IDNO && hiddenAtFirst && outlined;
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
                // IsWindowVisible also considers ancestors on the SSH service's
                // hidden window station. Wait for ShowWindow's own style instead.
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
        const int result = Ui::showDialog(title, L"Cross-thread close regression", Ui::DialogTone::Info,
            {{IDOK, L"Done", true}}, IDCANCEL, false, L"Test", 520);
        automation.join();
        std::cerr << "Dialog " << i << " returned " << result << "; click=" << clicked << '\n';
        passed = passed && clicked && result == IDOK;
    }
    passed = testEnterUsesFocusedButton(desktop) && passed;
    SetEvent(finished); watchdog.join(); CloseHandle(finished);
    SetThreadDesktop(original); CloseDesktop(desktop);
    std::cout << (passed ? "PASS: two sequential installer dialogs closed by cross-thread BM_CLICK, Enter clicks the focused button\n" : "FAIL: dialog result\n");
    return passed ? 0 : 1;
}
