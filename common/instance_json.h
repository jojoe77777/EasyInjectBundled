#pragma once
#include "../third_party/nlohmann/json.hpp"

namespace InstanceJson {
using Json = nlohmann::ordered_json;

inline Json parse(const std::string& text) {
    auto root = Json::parse(text);
    if (!root.is_object()) throw std::runtime_error("Instance JSON must be an object");
    if (root.contains("launcher") && !root["launcher"].is_object())
        throw std::runtime_error("Instance JSON launcher must be an object");
    return root;
}

inline std::string preLaunchCommand(const Json& root) {
    if (!root.contains("launcher")) return {};
    const auto& launcher = root["launcher"];
    if (!launcher.contains("preLaunchCommand") || launcher["preLaunchCommand"].is_null()) return {};
    return launcher["preLaunchCommand"].get<std::string>();
}

inline bool hasCommand(const Json& launcher, const char* key) {
    return launcher.contains(key) && launcher[key].is_string() &&
        launcher[key].get_ref<const std::string&>().find_first_not_of(" \t\r\n") != std::string::npos;
}

// An empty command uninstalls. ATLauncher cannot start an instance whose command is an empty string, and
// uses its global settings for keys that are missing.
inline std::string update(Json root, const std::string& command) {
    const bool installing = !command.empty();
    if (installing && !root.contains("launcher")) root["launcher"] = Json::object();
    if (root.contains("launcher")) {
        auto& launcher = root["launcher"];
        if (installing) {
            launcher["preLaunchCommand"] = command;
            launcher["enableCommands"] = true;
        } else if (launcher.erase("preLaunchCommand") && !hasCommand(launcher, "postExitCommand") &&
                   !hasCommand(launcher, "wrapperCommand")) {
            launcher.erase("enableCommands");
        }
    }
    return root.dump(4) + "\n";
}
}
