#pragma once
#include "config_file.h"
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>

// The wrapper command of the player that an installation replaces with ours, so that the uninstallation can put it back. It is in a
// file in the folder of the instance. The JAR and the macOS version use the same name.
namespace ReplacedCommand {
inline std::filesystem::path file(const std::filesystem::path& instanceDir) { return instanceDir / L"wrapper-command.before-toolscreen"; }

inline std::optional<std::string> read(const std::filesystem::path& instanceDir) {
    std::ifstream in(file(instanceDir), std::ios::binary);
    if (!in.is_open()) return {};
    return std::string(std::istreambuf_iterator<char>(in), {});
}

inline void discard(const std::filesystem::path& instanceDir) {
    std::error_code error;
    std::filesystem::remove(file(instanceDir), error);
}

// What an installation is about to replace: the command that the instance has now, if any.
struct Current {
    std::optional<std::string> own; // Without ours. Only if the launcher uses it.
    bool isOurs = false;            // Ours alone. What it replaced is in the file already.
};

inline void save(const std::filesystem::path& instanceDir, const Current& current) {
    if (current.isOurs) return;
    if (current.own) ConfigFile::write(file(instanceDir), *current.own);
    else discard(instanceDir);
}
}
