#pragma once
#include "instance_json.h"
#include <algorithm>
#include <cctype>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace LauncherSupport {
inline std::string lower(std::string s) {
    for (auto &c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
// Tokenize the quoting used by Windows process arguments without treating
// backslashes in filesystem paths as generic escape characters.
inline std::vector<std::string> arguments(const std::string &command) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < command.size()) {
        while (i < command.size() && (command[i] == ' ' || command[i] == '\t'))
            ++i;
        if (i == command.size())
            break;
        std::string arg;
        bool quoted = false;
        while (i < command.size()) {
            if (!quoted && (command[i] == ' ' || command[i] == '\t'))
                break;
            size_t slashes = 0;
            while (i < command.size() && command[i] == '\\') {
                ++slashes;
                ++i;
            }
            if (i < command.size() && command[i] == '"') {
                arg.append(slashes / 2, '\\');
                if (slashes % 2)
                    arg += '"';
                else
                    quoted = !quoted;
                ++i;
            } else {
                arg.append(slashes, '\\');
                if (i < command.size())
                    arg += command[i++];
            }
        }
        out.push_back(arg);
    }
    return out;
}
// Prism and MultiMC restart with the data folder they were started with. Other options are left out, because
// --launch would start the game.
inline std::string restartCommand(const std::string &exe, const std::string &command, const std::string &workingDir) {
    namespace fs = std::filesystem;
    const auto args = arguments(command);
    std::string folder;
    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i].compare(0, 6, "--dir=") == 0)
            folder = args[i].substr(6);
        else if ((args[i] == "-d" || args[i] == "--dir") && i + 1 < args.size())
            folder = args[++i];
    }
    // The launcher makes its data folder the working directory. Use that when the option has a relative path.
    if (!folder.empty() && !fs::u8path(folder).is_absolute()) {
        const auto current = fs::u8path(workingDir);
        std::error_code error;
        const bool isDataFolder = fs::exists(current / "prismlauncher.cfg", error) || fs::exists(current / "multimc.cfg", error);
        folder = isDataFolder ? workingDir : "";
    }
    const std::string quotedExe = "\"" + exe + "\"";
    if (folder.empty())
        return quotedExe;
    // Backslashes before a closing quote have to be doubled.
    const auto last = folder.find_last_not_of('\\');
    folder.append(last == std::string::npos ? folder.size() : folder.size() - last - 1, '\\');
    return quotedExe + " --dir \"" + folder + "\"";
}
inline bool isGameFolderName(const std::filesystem::path &folder) {
    const auto name = folder.filename().wstring();
    return _wcsicmp(name.c_str(), L"minecraft") == 0 || _wcsicmp(name.c_str(), L".minecraft") == 0;
}
// The instance that a folder belongs to. The game folder in an instance is named minecraft or .minecraft, but an
// instance can have that name too.
inline std::filesystem::path instanceRoot(const std::filesystem::path &folder) {
    if (!isGameFolderName(folder))
        return folder;
    const auto isInstance = [](const std::filesystem::path &path) {
        std::error_code error;
        return std::filesystem::exists(path / "instance.cfg", error) ||
               std::filesystem::exists(path / "instance.json", error) || path.parent_path().filename() == "profiles";
    };
    const auto parent = folder.parent_path();
    return !isInstance(parent) && isInstance(folder) ? folder : parent;
}
// Older versions read the file from the parent folder even if the instance itself is named minecraft.
inline std::filesystem::path prelaunchFile(const std::filesystem::path &exeFolder) {
    const auto file = instanceRoot(exeFolder) / "prelaunch.txt", old = exeFolder.parent_path() / "prelaunch.txt";
    std::error_code error;
    const bool useOld = isGameFolderName(exeFolder) && !std::filesystem::exists(file, error) &&
                        std::filesystem::exists(old, error);
    return useOld ? old : file;
}
inline bool isMcsr(const std::filesystem::path &instance) {
    std::ifstream file(instance / L"instance.json", std::ios::binary);
    if (!file)
        return false;
    try {
        auto root = InstanceJson::Json::parse(file);
        return root.is_object() && root.contains("lwjglVersion") && root["lwjglVersion"].is_object() &&
               root.contains("minecraftVersion") && root.contains("displayName");
    } catch (...) {
        return false;
    }
}
inline bool isGdLauncher(const std::filesystem::path &instance) {
    std::ifstream file(instance / L"instance.json", std::ios::binary);
    if (!file)
        return false;
    try {
        auto root = InstanceJson::Json::parse(file);
        return root.is_object() && root.contains("game_configuration") && root["game_configuration"].is_object();
    } catch (...) {
        return false;
    }
}
inline bool isAtLauncher(const std::string &command) {
    auto args = arguments(lower(command));
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "com.atlauncher.app")
            return true;
        if (args[i] == "-jar" && i + 1 < args.size()) {
            auto path = args[i + 1];
            auto slash = path.find_last_of("/\\");
            if (path.substr(slash == path.npos ? 0 : slash + 1) == "atlauncher.jar")
                return true;
        }
    }
    return false;
}
inline bool has(const std::vector<std::string> &args, const char *arg) {
    return std::find(args.begin(), args.end(), arg) != args.end();
}
// The class that java runs, in lower case. Empty if the command line does not name it, as with -jar.
inline std::string mainClass(const std::string &command) {
    const auto args = arguments(lower(command));
    const std::vector<std::string> optionsWithValue = {
        "-cp", "-classpath", "--class-path", "-p", "--module-path", "--upgrade-module-path", "--add-modules",
        "--limit-modules", "--add-reads", "--add-exports", "--add-opens", "--patch-module", "--enable-native-access"};
    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "-jar")
            return {};
        if ((args[i] == "-m" || args[i] == "--module") && i + 1 < args.size())
            return args[i + 1].substr(args[i + 1].find('/') + 1);
        if (has(optionsWithValue, args[i].c_str()))
            ++i;
        else if (args[i].rfind("-", 0) != 0 && args[i].rfind("@", 0) != 0)
            return args[i];
    }
    return {};
}
inline bool hasGameClass(const std::vector<std::string> &args) {
    for (const auto *entry :
         {"org.prismlauncher.entrypoint", "org.multimc.entrypoint", "net.minecraft.client.main.main",
          "net.fabricmc.loader.impl.launch.knot.knotclient", "net.fabricmc.loader.launch.knot.knotclient",
          "org.quiltmc.loader.impl.launch.knot.knotclient",
          "net.minecraft.launchwrapper.launch", "cpw.mods.modlauncher.launcher",
          "cpw.mods.bootstraplauncher.bootstraplauncher"}) {
        if (has(args, entry))
            return true;
    }
    // Forge and NeoForge changed their main classes several times. Their installers and servers use the same packages,
    // but only the game client gets an access token. The others are loaders that replace an old Forge.
    const bool isForge = std::any_of(args.begin(), args.end(), [](const std::string &arg) {
        for (const auto *package : {"net.minecraftforge.", "net.neoforged.", "com.gtnewhorizons.retrofuturabootstrap.",
                                    "com.cleanroommc.", "top.outlands.foundation."})
            if (arg.rfind(package, 0) == 0)
                return true;
        return false;
    });
    return isForge && has(args, "--accesstoken");
}
// lwjgl3ify restarts the game with all arguments, including the main class, in a file.
inline bool hasRestartFile(const std::vector<std::string> &args) {
    return std::any_of(args.begin(), args.end(), [](const std::string &arg) {
        return arg.rfind("@", 0) == 0 && arg.substr(arg.find_last_of("/\\@") + 1).rfind("lwjgl3ify-relaunch-", 0) == 0;
    });
}
// Stricter than isMinecraft: programs that mods start can have the game's Java options or its class as an argument.
inline bool runsGameClass(const std::string &command) {
    const auto args = arguments(lower(command));
    const auto main = mainClass(command);
    const bool isLauncherEntry = main == "org.prismlauncher.entrypoint" || main == "org.multimc.entrypoint";
    return hasRestartFile(args) ||
           ((isLauncherEntry || has(args, "--accesstoken")) && hasGameClass({main, "--accesstoken"}));
}
inline bool isMinecraft(const std::string &command) {
    const auto args = arguments(lower(command));
    if (hasGameClass(args) || hasRestartFile(args))
        return true;
    // Launchers pass this to every Minecraft version, whatever its mod loader is.
    return std::any_of(args.begin(), args.end(), [](const std::string &arg) {
        return arg.rfind("-xx:heapdumppath=mojangtricksinteldriversforperformance", 0) == 0;
    });
}
} // namespace LauncherSupport
