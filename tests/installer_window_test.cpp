// The layout and the texts of the installer windows, with the real fonts and without opening a window.
#include "../common/installer_texts.h"
#include "../common/installer_window.h"
#include <iostream>
#include <set>
#include <stdexcept>

using namespace InstallerTexts;
using namespace InstallerWindow::Detail;
namespace fs = std::filesystem;

static void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
static Picture layout(const Content& content, UINT dpi = 96) {
    return Layout(content, dpi, [&] { return content.progressText(1, 2); }).take();
}
static size_t lines(const Picture& picture) {
    std::set<float> baselines;
    for (const auto& glyphs : picture.glyphs) baselines.insert(glyphs.positions[0].Y);
    return baselines.size();
}
static std::string text(const Content& content) { return fs::path(plainText(content)).u8string(); }

static const Brand brand{L"Toolscreen", L"1.5.4"};
static const fs::path instance = L"C:\\Users\\Player\\AppData\\Roaming\\PrismLauncher\\instances\\Speedrun 1.16.1";
static const fs::path dlls = L"C:\\Users\\Player\\.config\\toolscreen\\dlls";

static void testLayout() {
    require(Fonts::get() != nullptr, "the fonts load");
    LOGFONTW font{};
    GetObjectW(Fonts::get()->face(SEMIBOLD).font, sizeof(font), &font);
    require(std::wstring(font.lfFaceName) == L"TscFigt SemiBold", "the embedded font is used");

    const auto longName = instance.parent_path() / (std::wstring(90, L'W') + L" \u914d\u7f6e");
    const std::vector<Content> contents = {
        installed(brand, instance), installed(brand, longName), confirmUninstall(brand, longName), setup(brand),
        defender(brand, dlls), defender(brand, longName), defenderManual(brand, dlls),
        managedByMcsr(brand), installFailed(brand, cannotAccess(longName / L"instance.cfg")),
        installFailed(brand, {Failure::Reason::Sandbox}), installFailed(brand, {Failure::Reason::WrapperScript}),
        installFailed(brand, {Failure::Reason::SpaceInPath, longName.wstring()}), installFailed(brand, {Failure::Reason::DollarInPath, longName.wstring()}),
        installFailed(brand, other(std::string(300, 'x'))), updateAvailable(brand, L"1.6.0", L"https://example.com"),
        downloadingUpdate(brand, L"1.6.0"), downloading(brand, longName / L"Toolscreen.exe")};
    for (const auto& content : contents) {
        const auto normal = layout(content);
        for (const UINT dpi : {96u, 120u, 144u, 192u}) {
            const auto picture = layout(content, dpi);
            const float scale = dpi / 96.0f;
            require(lines(picture) == lines(normal), "the lines break at the same places at every DPI");
            for (const auto& glyphs : picture.glyphs)
                for (const auto& at : glyphs.positions)
                    require(at.X >= SIDE * scale - 1 && at.X < (WIDTH - SIDE) * scale, "the text stays inside the margins");
            for (const auto& choice : picture.choices)
                require(choice.X >= SIDE * scale - 1 && choice.GetRight() <= (WIDTH - SIDE) * scale + 1 && choice.GetBottom() < picture.height,
                        "the buttons stay inside the margins");
        }
    }
    require(lines(layout(installed(brand, instance))) == 3, "a normal window has one line for each text");
    require(lines(layout(defender(brand, dlls))) == 6, "the title, four lines of text and one folder");
}

static void testFallbackFonts() {
    const auto picture = layout(uninstalled(brand, L"C:\\\u914d\u7f6e \u0418\u0433\u0440\u0430 \ud55c \U0001F600 e\u0301"));
    bool usesFallback = false;
    for (const auto& glyphs : picture.glyphs) {
        usesFallback |= glyphs.face >= WEIGHTS;
        require(std::find(glyphs.ids.begin(), glyphs.ids.end(), UINT16(0)) == glyphs.ids.end(), "no character is shown as a box");
    }
    require(usesFallback, "another font has the characters that Figtree lacks");
}

static void testShortPath() {
    const auto shorten = [](const fs::path& path, size_t limit) {
        return shortenPath(path, [limit](const std::wstring& text) { return text.size() <= limit; });
    };
    require(shorten(instance, 200) == instance.wstring(), "a path that fits is not changed");
    require(shorten(instance, 45) == L"C:\\Users\\Player\\\u2026\\instances\\Speedrun 1.16.1", "the middle is left out");
    require(shorten(instance, 5) == L"C:\\\u2026\\instances\\Speedrun 1.16.1", "the drive and the last two parts stay");
    require(shorten(L"C:\\instances\\Speedrun", 5) == L"C:\\instances\\Speedrun", "nothing to leave out");
    require(shorten(L"\\\\server\\share\\a\\b\\c\\d", 5) == L"\\\\server\\share\\\u2026\\c\\d", "a network share stays whole");
}

static void testFailures() {
    const fs::path file = instance / L"instance.cfg";
    const auto failed = [](const std::exception& error) { return text(installFailed(brand, failureOf(error))); };
    require(failed(ConfigFile::Error("Cannot replace config file", file, ERROR_SHARING_VIOLATION)) ==
                "Toolscreen could not be installed\nAccess to instance.cfg was denied. Close the program that is currently using it (or "
                "restart your pc), then try again.\n" + file.u8string(),
            "a file that is in use");
    const std::error_code denied(ERROR_ACCESS_DENIED, std::system_category());
    require(failureOf(fs::filesystem_error("copy_file", L"C:\\a.exe", file, denied)).detail == file.wstring(), "the file that was written is named");
    require(failed(ConfigFile::Error("Cannot replace config file", file, ERROR_DISK_FULL)) ==
                "Toolscreen could not be installed\nSomething went wrong: Cannot replace config file (Windows error 112)",
            "a full disk is not a denied access");
    require(failed(std::runtime_error("Invalid JSON")) == "Toolscreen could not be installed\nSomething went wrong: Invalid JSON", "any other reason");
    require(text(uninstallFailed(brand, {Failure::Reason::Launcher, L"MultiMC"})) ==
                "Toolscreen could not be uninstalled\nMultiMC did not close. Close the launcher, then try the Toolscreen installation again.",
            "a launcher that does not close");
    require(text(installFailed(brand, {Failure::Reason::Modrinth, L"database is locked"})) ==
                "Toolscreen could not be installed\nToolscreen could not read this instance from Modrinth App.\ndatabase is locked",
            "the Modrinth database");
    using WrapperCommand::Unsupported;
    require(failed(Unsupported(Unsupported::Problem::Sandbox)) ==
                "Toolscreen could not be installed\nModrinth App runs this instance in a sandbox, and Toolscreen can\xE2\x80\x99t load there. "
                "Turn off sandboxing for this instance, then try again.",
            "a sandboxed instance");
    require(failed(Unsupported(Unsupported::Problem::Script)) ==
                "Toolscreen could not be installed\nThe wrapper command in ATLauncher contains %\"command\"%, and Toolscreen can\xE2\x80\x99t be "
                "combined with it. Remove that command, then try again.",
            "a wrapper command that is a script");
    require(failed(Unsupported(Unsupported::Problem::Space, dlls.u8string())) ==
                "Toolscreen could not be installed\nATLauncher can\xE2\x80\x99t use the folder of Toolscreen, because its path has a space:\n" + dlls.u8string(),
            "a space in the path");
    require(failed(Unsupported(Unsupported::Problem::Dollar, dlls.u8string())) ==
                "Toolscreen could not be installed\nThe launcher can\xE2\x80\x99t use the folder of Toolscreen, because its path has a $:\n" + dlls.u8string(),
            "a dollar sign in the path");
    require(decode("caf\xC3\xA9") == L"caf\u00e9", "UTF-8");
    if (GetACP() == 1252) require(decode("caf\xE9") == L"caf\u00e9", "the ANSI code page");
}

static void testTexts() {
    require(text(defenderManual(brand, dlls)).find("and add this entry:\nFolder C:\\Users") != std::string::npos, "one entry");
    require(text(defender(brand, dlls)).find("Toolscreen loads its own DLLs into Minecraft, but") != std::string::npos, "the reason");
    require(updateAvailable(brand, L"1.6.0", L"").choices.size() == 2, "no link without an address");
    const auto progress = downloadingUpdate(brand, L"1.6.0").progressText;
    require(progress(13002342, 23488102) == L"12.4 MB of 22.4 MB" && progress(13002342, 0) == L"12.4 MB", "the downloaded part");
}

// The message box that replaces a window that cannot be created.
static void testMessageBox() {
    const auto check = [](const Content& content, UINT buttons, int yes, int no, int cancel) {
        const auto answers = messageBoxChoices(content);
        return answers.buttons == buttons && answers.yes == yes && answers.no == no && answers.cancel == cancel;
    };
    require(check(setup(brand), MB_OK, Done, Done, Done), "one button");
    require(check(managedByMcsr(brand), MB_OK, Done, Done, Done), "a link that opens a site is no answer");
    require(check(installed(brand, instance), MB_YESNO, Done, Uninstall, Done), "Uninstall can be reached");
    require(check(confirmUninstall(brand, instance), MB_YESNO, Uninstall, Cancel, Cancel), "a question");
    require(check(updateAvailable(brand, L"1.6.0", L"https://example.com"), MB_YESNO, Update, Cancel, Cancel), "the update");
    require(check(defender(brand, dlls), MB_YESNOCANCEL, AddExclusions, Skip, Exit), "three answers");
    require(check(defenderManual(brand, dlls), MB_YESNOCANCEL, ExclusionsAdded, TryAgain, Exit), "the most useful three answers");
}

int main() {
    try {
        testLayout();
        testFallbackFonts();
        testShortPath();
        testFailures();
        testTexts();
        testMessageBox();
        std::cout << "PASS: layout at four DPIs, fallback fonts, short paths, failure texts, message box answers\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
