#pragma once

#include <string>
#include <vector>

namespace InstanceCfg {

inline std::string normalized(const std::string& line) {
    const auto first = line.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    auto text = line.substr(first, line.find_last_not_of(" \t\r\n") - first + 1);
    if (text.compare(0, 3, "\xEF\xBB\xBF") == 0) return normalized(text.substr(3));
    return text;
}

inline std::string key(const std::string& line) {
    const auto text = normalized(line);
    const auto equals = text.find('=');
    return equals == std::string::npos ? "" : normalized(text.substr(0, equals));
}

inline std::string preLaunchCommand(const std::vector<std::string>& lines) {
    std::string section = "General", misplaced;
    bool foundMisplaced = false;
    for (const auto& line : lines) {
        const auto text = normalized(line);
        if (text.size() > 1 && text.front() == '[' && text.back() == ']') {
            section = text.substr(1, text.size() - 2);
        } else if (key(line) == "PreLaunchCommand") {
            const auto value = text.substr(text.find('=') + 1);
            if (section == "General") return value;
            if (!foundMisplaced) { misplaced = value; foundMisplaced = true; }
        }
    }
    return misplaced;
}

// Repair legacy entries in other sections as well as installing into General. An empty command uninstalls.
inline std::vector<std::string> update(const std::vector<std::string>& lines, const std::string& command) {
    std::vector<std::string> updated;
    size_t insertion = std::string::npos;
    bool hadPreLaunch = false;
    bool hadOverride = false;
    bool hasOtherCommands = false;
    for (const auto& line : lines) {
        const auto name = key(line);
        if (name == "PreLaunchCommand") {
            hadPreLaunch = true;
        } else if (name == "OverrideCommands") {
            hadOverride = true;
        } else {
            const bool otherCommand = name == "WrapperCommand" || name == "PostExitCommand";
            if (otherCommand && !normalized(line.substr(line.find('=') + 1)).empty()) hasOtherCommands = true;
            updated.push_back(line);
            if (insertion == std::string::npos && normalized(line) == "[General]") {
                insertion = updated.size();
            }
        }
    }

    const bool installing = !normalized(command).empty();
    if (!installing && !hadPreLaunch) return lines;
    // An override without commands would still hide the launcher's global commands.
    if (!installing && !(hadOverride && hasOtherCommands)) return updated;
    if (insertion == std::string::npos) {
        std::string header = "[General]";
        if (!updated.empty() && updated.front().compare(0, 3, "\xEF\xBB\xBF") == 0) {
            updated.front().erase(0, 3);
            header.insert(0, "\xEF\xBB\xBF");
        }
        updated.insert(updated.begin(), header);
        insertion = 1;
    }
    if (installing) {
        updated.insert(updated.begin() + insertion++, "PreLaunchCommand=" + command);
    }
    updated.insert(updated.begin() + insertion, "OverrideCommands=true");
    return updated;
}

} // namespace InstanceCfg
