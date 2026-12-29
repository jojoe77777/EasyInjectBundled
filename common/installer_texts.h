#pragma once
#include "config_file.h"
#include "installer_window.h"
#include "wrapper_command.h"
#include <cstdio>
#include <exception>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

// All texts of the installer windows. The jar has the same windows with the same texts.
namespace InstallerTexts {
using InstallerWindow::Block;
using InstallerWindow::Choice;
using InstallerWindow::Content;
using InstallerWindow::Icon;
using InstallerWindow::Look;
using InstallerWindow::Span;
using Kind = Block::Kind;

struct Brand {
    std::wstring name;
    std::wstring version;
};
enum Answer {
    Done = IDOK,
    Cancel = IDCANCEL,
    Install = 100,
    Uninstall,
    AddExclusions,
    TryAgain,
    ExclusionsAdded,
    OpenWindowsSecurity,
    Skip,
    Continue,
    GoBack,
    Exit,
    Update,
    ReleaseNotes,
    ToolscreenDiscord,
    McsrDiscord,
};

// Why something could not be installed or uninstalled.
struct Failure {
    enum class Reason { Other, File, Launcher, Modrinth, Sandbox, WrapperScript, SpaceInPath, DollarInPath };
    Reason reason = Reason::Other;
    std::wstring detail; // The path of the file or folder, the name of the launcher, or what went wrong.
};

// UTF-8, or the ANSI code page that Windows uses in its error messages.
inline std::wstring decode(const std::string& text) {
    for (const auto& [codePage, flags] : {std::pair<UINT, DWORD>(CP_UTF8, MB_ERR_INVALID_CHARS), {CP_ACP, 0}}) {
        const int length = MultiByteToWideChar(codePage, flags, text.c_str(), static_cast<int>(text.size()), nullptr, 0);
        if (length <= 0) continue;
        std::wstring result(length, L'\0');
        MultiByteToWideChar(codePage, flags, text.c_str(), static_cast<int>(text.size()), result.data(), length);
        return result;
    }
    return {};
}

inline Failure other(const std::string& reason) { return {Failure::Reason::Other, decode(reason)}; }
inline Failure cannotAccess(const std::filesystem::path& file) { return {Failure::Reason::File, file.wstring()}; }

// A full disk and the like are not solved by closing a program, so they are shown as they are.
inline Failure failureOf(const std::exception& exception) {
    if (const auto* error = dynamic_cast<const WrapperCommand::Unsupported*>(&exception)) {
        using Problem = WrapperCommand::Unsupported::Problem;
        const auto reason = error->problem == Problem::Sandbox  ? Failure::Reason::Sandbox
                            : error->problem == Problem::Script ? Failure::Reason::WrapperScript
                            : error->problem == Problem::Space  ? Failure::Reason::SpaceInPath
                                                                : Failure::Reason::DollarInPath;
        return {reason, decode(error->what())};
    }
    if (const auto* error = dynamic_cast<const ConfigFile::Error*>(&exception))
        if (ConfigFile::isInUse(error->code)) return cannotAccess(error->file);
    if (const auto* error = dynamic_cast<const std::filesystem::filesystem_error*>(&exception))
        if (error->code().category() == std::system_category() && ConfigFile::isInUse(error->code().value()))
            return cannotAccess(error->path2().empty() ? error->path1() : error->path2());
    return other(exception.what());
}

inline Choice go(int id, const wchar_t* label) { return {id, label, Look::Go}; }
inline Choice plain(int id, const wchar_t* label) { return {id, label, Look::Plain}; }
inline Choice link(int id, const wchar_t* label) { return {id, label, Look::Link}; }

inline Content content(const Brand& brand, Icon icon, const std::wstring& title, std::vector<Block> blocks, std::vector<Choice> choices,
                       int cancelled, int focused) {
    return {brand.name + L" " + brand.version, icon, title, std::move(blocks), std::move(choices), focused, cancelled};
}
// A window with one button.
inline Content message(const Brand& brand, Icon icon, const std::wstring& title, std::vector<Block> blocks, const wchar_t* button) {
    return content(brand, icon, title, std::move(blocks), {go(Done, button)}, Done, Done);
}

// ---- Install and uninstall ------------------------------------------------------------------------------------------

inline Content installed(const Brand& brand, const std::filesystem::path& instance) {
    return content(brand, Icon::Ok, L"Installation completed",
                   {{Kind::Text, {{instance.filename().wstring(), true}, {L" now has " + brand.name + L" " + brand.version}}},
                    {Kind::ShortPath, {{instance.wstring()}}}},
                   {link(Uninstall, L"Uninstall"), go(Done, L"Done")}, Done, Done);
}

inline Content setup(const Brand& brand) {
    return message(brand, Icon::Folder, L"Move this file into your instance folder",
                   {{Kind::Text,
                     {{L"Right-click the instance in your launcher and choose the entry below. Put this file into the folder that "
                       L"opens, then double-click it."}}},
                    {Kind::Columns,
                     {{L"Prism Launcher:"}, {L"Folder", true}, {L"MultiMC:"}, {L"Instance Folder", true},
                      {L"ATLauncher:"}, {L"Open Folder", true}, {L"Modrinth App:"}, {L"\u22ee Open folder", true}}}},
                   L"Close");
}

inline Content closeAtLauncher(const Brand& brand, bool isUninstalling) {
    const wchar_t* label = isUninstalling ? L"Uninstall" : L"Install";
    auto result = content(brand, Icon::Info, L"Close ATLauncher first",
                          {{Kind::Text,
                            {{brand.name + L" can\u2019t change this instance while ATLauncher is open. Close it, then click " + label + L"."}}}},
                          {go(TryAgain, label), plain(Cancel, L"Cancel")}, Cancel, TryAgain);
    result.isTopMost = false;
    return result;
}

inline Content managedByMcsr(const Brand& brand) {
    auto toolscreen = link(ToolscreenDiscord, L"Toolscreen Discord"), mcsr = link(McsrDiscord, L"MCSR Ranked Discord");
    toolscreen.opens = L"https://discord.gg/A2v6bCJg6K";
    mcsr.opens = L"https://discord.mcsrranked.com/";
    auto result = content(brand, Icon::Info, L"Turn on " + brand.name + L" in MCSR Launcher",
                          {{Kind::Text,
                            {{L"When using MCSR Launcher, " + brand.name +
                              L" installation is handled by the launcher. Go to Edit instance > Tools and tick " + brand.name + L"."}}}},
                          {toolscreen, mcsr, go(Done, L"Close")}, Done, Done);
    result.isTopMost = false;
    return result;
}

inline Content gdLauncher(const Brand& brand) {
    return message(brand, Icon::Info, L"GDLauncher is not supported",
                   {{Kind::Text, {{L"Use an instance in Prism Launcher, MultiMC, ATLauncher or Modrinth App."}}}}, L"Close");
}

inline std::vector<Block> failureBlocks(const Brand& brand, const Failure& failure) {
    switch (failure.reason) {
    case Failure::Reason::File:
        return {{Kind::Text,
                 {{L"Access to "},
                  {std::filesystem::path(failure.detail).filename().wstring(), true},
                  {L" was denied. Close the program that is currently using it (or restart your pc), then try again."}}},
                {Kind::Path, {{failure.detail}}}};
    case Failure::Reason::Launcher:
        return {{Kind::Text,
                 {{failure.detail + L" did not close. Close the launcher, then try the " + brand.name + L" installation again."}}}};
    case Failure::Reason::Modrinth:
        return {{Kind::Text, {{brand.name + L" could not read this instance from Modrinth App."}}}, {Kind::Path, {{failure.detail}}}};
    case Failure::Reason::Sandbox:
        return {{Kind::Text,
                 {{L"Modrinth App runs this instance in a sandbox, and " + brand.name +
                   L" can\u2019t load there. Turn off sandboxing for this instance, then try again."}}}};
    case Failure::Reason::WrapperScript:
        return {{Kind::Text,
                 {{L"The wrapper command in ATLauncher contains %\"command\"%, and " + brand.name +
                   L" can\u2019t be combined with it. Remove that command, then try again."}}}};
    case Failure::Reason::SpaceInPath:
        return {{Kind::Text, {{L"ATLauncher can\u2019t use the folder of " + brand.name + L", because its path has a space:"}}},
                {Kind::Path, {{failure.detail}}}};
    case Failure::Reason::DollarInPath:
        return {{Kind::Text, {{L"The launcher can\u2019t use the folder of " + brand.name + L", because its path has a $:"}}},
                {Kind::Path, {{failure.detail}}}};
    default: return {{Kind::Text, {{L"Something went wrong: " + failure.detail}}}};
    }
}
inline Content installFailed(const Brand& brand, const Failure& failure) {
    return message(brand, Icon::Bad, brand.name + L" could not be installed", failureBlocks(brand, failure), L"Close");
}
inline Content uninstallFailed(const Brand& brand, const Failure& failure) {
    return message(brand, Icon::Bad, brand.name + L" could not be uninstalled", failureBlocks(brand, failure), L"Close");
}

inline Content confirmUninstall(const Brand& brand, const std::filesystem::path& instance) {
    return content(brand, Icon::Bin, L"Uninstall " + brand.name + L" from this instance?",
                   {{Kind::Text, {{brand.name + L" will be removed from "}, {instance.filename().wstring(), true}}}},
                   {{Uninstall, L"Uninstall", Look::Delete}, plain(Cancel, L"Cancel")}, Cancel, Cancel);
}
inline Content uninstalled(const Brand& brand, const std::filesystem::path& instance) {
    return message(brand, Icon::Ok, brand.name + L" is uninstalled",
                   {{Kind::Text, {{instance.filename().wstring(), true}, {L" no longer has " + brand.name}}}}, L"Done");
}

// ---- Windows Defender -----------------------------------------------------------------------------------------------

inline Block exclusionRow(const std::filesystem::path& folder) { return {Kind::Rows, {{L"Folder"}, {folder.wstring(), true}}}; }

inline Content defender(const Brand& brand, const std::filesystem::path& folder) {
    return content(brand, Icon::Shield, L"Allow " + brand.name + L" in Windows Defender",
                   {{Kind::Text,
                     {{brand.name +
                       L" loads its own DLLs into Minecraft, but antivirus programs treat this as suspicious behaviour. To "
                       L"prevent Windows Defender from deleting your " +
                       brand.name + L" files, click \"Add exclusions\", then allow the administrator prompt that pops up."}}},
                    exclusionRow(folder)},
                   {link(Exit, L"Exit"), go(AddExclusions, L"Add exclusions"), plain(Skip, L"Skip")}, Exit, AddExclusions);
}

inline Content defenderManual(const Brand& brand, const std::filesystem::path& folder) {
    auto openSecurity = plain(OpenWindowsSecurity, L"Open Windows Security");
    openSecurity.opens = L"windowsdefender://threat";
    return content(brand, Icon::Shield, L"Add the exclusions yourself",
                   {{Kind::Text,
                     {{brand.name +
                       L" could not add the exclusions. In Windows Security, go to Virus & threat protection > Manage settings > Add or "
                       L"remove exclusions, and add this entry:"}}},
                    exclusionRow(folder),
                    {Kind::Small, {{L"On a work or school PC, only your administrator may be able to do this."}}}},
                   {link(Skip, L"Skip"), link(Exit, L"Exit"), openSecurity, plain(TryAgain, L"Try again"),
                    go(ExclusionsAdded, L"I\u2019ve added them")},
                   Exit, ExclusionsAdded);
}

inline Content defenderSkip(const Brand& brand) {
    return content(brand, Icon::Shield, L"Continue without the exclusions?",
                   {{Kind::Text,
                     {{L"Windows Defender may randomly delete " + brand.name +
                       L"'s files in the future. If that happens, run this installer again and add the exclusions."}}}},
                   {go(Continue, L"Continue"), plain(GoBack, L"Go back")}, GoBack, Continue);
}

inline Content defenderUnknown(const Brand& brand) {
    return message(brand, Icon::Shield, L"Could not check the exclusions",
                   {{Kind::Text,
                     {{brand.name + L" was unable to verify if the Windows Defender exclusions were added correctly. We recommend "
                                    L"checking to make sure the exclusion was added."}}}},
                   L"Continue");
}

// ---- Update ---------------------------------------------------------------------------------------------------------

inline Content updateAvailable(const Brand& brand, const std::wstring& newVersion, const std::wstring& releasesUrl) {
    auto result = content(brand, Icon::Down, brand.name + L" " + newVersion + L" is available",
                          {{Kind::Text, {{L"Update from " + brand.version + L" to " + newVersion + L"?"}}}},
                          {plain(Cancel, L"Not now"), go(Update, L"Update")}, Cancel, Update);
    if (!releasesUrl.empty()) result.choices.insert(result.choices.begin(), {ReleaseNotes, L"Release notes", Look::Link, releasesUrl});
    return result;
}

inline std::wstring megabytes(uint64_t bytes) {
    wchar_t text[32];
    swprintf_s(text, L"%.1f MB", static_cast<double>(bytes) / (1024 * 1024));
    return text;
}
inline Content downloadingUpdate(const Brand& brand, const std::wstring& newVersion) {
    auto result = content(brand, Icon::Down, L"Downloading " + brand.name + L" " + newVersion, {{Kind::Progress}, {Kind::ProgressText}},
                          {}, Cancel, Cancel);
    result.progressText = [](uint64_t done, uint64_t total) {
        return total ? megabytes(done) + L" of " + megabytes(total) : megabytes(done);
    };
    return result;
}

inline Content restartInstance(const Brand& brand) {
    return message(brand, Icon::Again, L"Start the instance again",
                   {{Kind::Text,
                     {{brand.name + L" stopped this launch so it can finish the update. Close this window, then click Play in your launcher."}}}},
                   L"OK");
}
inline Content updateFailed(const Brand& brand, const std::wstring& reason) {
    return message(brand, Icon::Bad, L"The update did not work",
                   {{Kind::Text, {{reason + L" The game starts with version " + brand.version + L"."}}}}, L"OK");
}

// ---- The separate downloader ----------------------------------------------------------------------------------------

inline Content downloading(const Brand& brand, const std::filesystem::path& target) {
    return content(brand, Icon::Down, L"Downloading " + brand.name,
                   {{Kind::Progress}, {Kind::Small, {{L"Saving to:"}}}, {Kind::Path, {{target.wstring()}}}}, {}, Cancel, Cancel);
}
inline Content downloaded(const Brand& brand, const std::filesystem::path& target) {
    return message(brand, Icon::Ok, brand.name + L" is downloaded",
                   {{Kind::Text,
                     {{L"This file only downloads the installer. To install " + brand.name +
                       L", open the new file, after moving it into your instance folder:"}}},
                    {Kind::Path, {{target.wstring()}}}},
                   L"Close");
}
inline Content downloadFailed(const Brand& brand, const std::wstring& reason) {
    return message(brand, Icon::Bad, L"The download did not work", {{Kind::Text, {{L"Something went wrong: " + reason}}}}, L"Close");
}
} // namespace InstallerTexts
