#pragma once
#include "../third_party/nlohmann/json.hpp"
#include "replaced_command.h"
#include "wrapper_command.h"

// instance.json of ATLauncher, and configs/ATLauncher.json for all instances. A command that is missing in the instance comes from there.
namespace InstanceJson {
using Json = nlohmann::ordered_json;

inline Json parse(const std::string& text) {
    auto root = Json::parse(text);
    if (!root.is_object()) throw std::runtime_error("Instance JSON must be an object");
    if (root.contains("launcher") && !root["launcher"].is_object())
        throw std::runtime_error("Instance JSON launcher must be an object");
    return root;
}

inline bool has(const Json& settings, const char* key) { return settings.contains(key) && settings[key].is_string(); }
inline std::string text(const Json& settings, const char* key) { return has(settings, key) ? settings[key].get<std::string>() : ""; }
inline bool hasCommand(const Json& settings, const char* key) { return !WrapperCommand::trim(text(settings, key)).empty(); }
inline Json launcherOf(const Json& root) { return root.value("launcher", Json::object()); }

inline const char* const COMMANDS[] = {"preLaunchCommand", "postExitCommand", "wrapperCommand"};
// Hides a command of ATLauncher.json. ATLauncher cannot start an instance whose command is an empty string.
constexpr const char* NO_COMMAND = "cmd /c exit 0";

inline bool isEnabled(const Json& instance, const Json& launcher) {
    for (const auto* settings : {&instance, &launcher})
        if (settings->contains("enableCommands") && (*settings)["enableCommands"].is_boolean()) return (*settings)["enableCommands"].get<bool>();
    return false;
}

inline std::string activeWrapper(const Json& launcher, const Json& general) {
    return isEnabled(launcher, general) ? text(has(launcher, "wrapperCommand") ? launcher : general, "wrapperCommand") : "";
}

// Whether ATLauncher starts this instance with our wrapper command.
inline bool usesWrapper(const Json& root, const Json& general) {
    return WrapperCommand::containsInAtLauncher(activeWrapper(launcherOf(root), general));
}

// An installation turns the commands on. If the player has turned them off, their texts must not become active, so they leave the
// file, and uninstall needs a copy of it.
inline bool needsCopy(const Json& root, const Json& general, bool hasCopy) {
    const auto launcher = launcherOf(root);
    if (isEnabled(launcher, general) || (hasCopy && WrapperCommand::containsInAtLauncher(text(launcher, "wrapperCommand")))) return false;
    for (const auto* key : COMMANDS)
        if (has(launcher, key) || has(general, key)) return true;
    return false;
}

inline std::string write(const Json& root) { return root.dump(4) + "\n"; }

inline std::string install(Json root, const Json& general, const std::string& path, const std::string& brand) {
    if (!root.contains("launcher")) root["launcher"] = Json::object();
    auto& launcher = root["launcher"];
    if (!isEnabled(launcher, general)) {
        for (const auto* key : {"preLaunchCommand", "postExitCommand"}) {
            if (has(launcher, key)) launcher.erase(key);
            if (has(general, key)) launcher[key] = NO_COMMAND;
        }
    }
    launcher["wrapperCommand"] = path;
    launcher["enableCommands"] = true;
    if (WrapperCommand::isOurPreLaunch(text(launcher, "preLaunchCommand"), brand)) {
        launcher.erase("preLaunchCommand");
        // An older version turned the commands on for its own one.
        if (has(general, "preLaunchCommand") && !isEnabled(Json::object(), general)) launcher["preLaunchCommand"] = NO_COMMAND;
    }
    return write(root);
}

inline ReplacedCommand::Current currentWrapper(const Json& root, const Json& general) {
    const auto launcher = launcherOf(root);
    if (!has(launcher, "wrapperCommand")) {
        // Only this instance has the commands of the launcher turned on. It stays so with a command of its own.
        const auto shared = isEnabled(Json::object(), general) ? "" : WrapperCommand::withoutInAtLauncher(activeWrapper(launcher, general));
        return {shared.empty() ? std::nullopt : std::optional(shared)};
    }
    const auto own = text(launcher, "wrapperCommand"), rest = WrapperCommand::withoutInAtLauncher(own);
    if (rest.empty() && WrapperCommand::containsInAtLauncher(own)) return {{}, true};
    return {isEnabled(launcher, general) ? std::optional(rest) : std::nullopt};
}

inline bool hasOnlyOurCommands(const Json& launcher) {
    for (const auto* key : {"preLaunchCommand", "postExitCommand"})
        if (has(launcher, key) && text(launcher, key) != NO_COMMAND) return false;
    const auto wrapper = text(launcher, "wrapperCommand");
    return WrapperCommand::containsInAtLauncher(wrapper) && WrapperCommand::withoutInAtLauncher(wrapper).empty();
}

// before is the copy for which needsCopy asked, or null. replaced is the wrapper command that the instance had, if any.
inline std::string uninstall(Json root, const Json& general, const std::string& brand, const Json& before = nullptr,
                             const std::optional<std::string>& replaced = {}) {
    if (!root.contains("launcher")) return write(root);
    auto& launcher = root["launcher"];
    if (before.is_object() && hasOnlyOurCommands(launcher)) {
        const auto old = launcherOf(before);
        const auto restore = [&](const char* key) {
            launcher.erase(key);
            if (old.contains(key) && text(old, key) != NO_COMMAND) launcher[key] = old[key];
        };
        restore("enableCommands");
        for (const auto* key : COMMANDS) restore(key);
        if (WrapperCommand::isOurPreLaunch(text(launcher, "preLaunchCommand"), brand)) launcher.erase("preLaunchCommand");
        auto own = WrapperCommand::withoutInAtLauncher(text(launcher, "wrapperCommand"));
        if (own.empty()) own = replaced.value_or("");
        if (has(launcher, "wrapperCommand") && own.empty()) launcher.erase("wrapperCommand");
        else if (WrapperCommand::containsInAtLauncher(text(launcher, "wrapperCommand"))) launcher["wrapperCommand"] = own;
        return write(root);
    }
    bool isFound = false;
    if (WrapperCommand::containsInAtLauncher(text(launcher, "wrapperCommand"))) {
        isFound = true;
        auto own = WrapperCommand::withoutInAtLauncher(text(launcher, "wrapperCommand"));
        if (own.empty()) own = replaced.value_or("");
        if (own.empty() || own == WrapperCommand::withoutInAtLauncher(activeWrapper(Json::object(), general))) launcher.erase("wrapperCommand");
        else launcher["wrapperCommand"] = own;
    }
    if (WrapperCommand::isOurPreLaunch(text(launcher, "preLaunchCommand"), brand)) {
        isFound = true;
        launcher.erase("preLaunchCommand");
    }
    const bool isHidden = text(launcher, "preLaunchCommand") == NO_COMMAND;
    const bool hasCommands = (hasCommand(launcher, "preLaunchCommand") && !isHidden) || hasCommand(launcher, "postExitCommand") || hasCommand(launcher, "wrapperCommand");
    if (isFound && !hasCommands) {
        launcher.erase("enableCommands");
        if (isHidden) launcher.erase("preLaunchCommand");
    }
    return write(root);
}
}
