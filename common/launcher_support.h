#pragma once
#include "instance_json.h"
#include <algorithm>
#include <cctype>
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
inline bool isMinecraft(const std::string &command) {
    auto args = arguments(lower(command));
    for (const auto *entry :
         {"org.prismlauncher.entrypoint", "org.multimc.entrypoint", "mojangtricksinteldriversforperformance",
          "net.minecraft.client.main.main", "net.fabricmc.loader.impl.launch.knot.knotclient",
          "net.fabricmc.loader.launch.knot.knotclient", "org.quiltmc.loader.impl.launch.knot.knotclient",
          "net.minecraft.launchwrapper.launch", "cpw.mods.modlauncher.launcher",
          "cpw.mods.bootstraplauncher.bootstraplauncher"}) {
        if (std::find(args.begin(), args.end(), entry) != args.end())
            return true;
    }
    return false;
}
} // namespace LauncherSupport
