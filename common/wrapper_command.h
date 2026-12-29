#pragma once
#include <stdexcept>
#include <string>
#include <vector>

// Edits the text of wrapper commands and pre-launch commands. Paths and commands are UTF-8.
// A launcher runs "<wrapper command> <java> <arguments>". Ours is the last argument, so that Java follows directly.
namespace WrapperCommand {
constexpr const char* FILE_NAME = "toolscreen-wrapper.exe";

// Something in the player's setup that a wrapper command does not work with. The text is the path that has the problem, or empty.
struct Unsupported : std::runtime_error {
    enum class Problem { Sandbox, Script, Space, Dollar };
    Problem problem;
    explicit Unsupported(Problem problem, const std::string& path = {}) : std::runtime_error(path), problem(problem) {}
};

inline bool isSpace(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }

inline std::string trim(const std::string& text) {
    size_t begin = 0, end = text.size();
    while (begin < end && isSpace(text[begin])) ++begin;
    while (end > begin && isSpace(text[end - 1])) --end;
    return text.substr(begin, end - begin);
}

inline std::string lower(std::string text) {
    for (char& c : text)
        if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return text;
}

struct Argument {
    size_t begin, end; // In the command, with the quotes.
    std::string value;
};

// Both kinds of quotes join words. In quotes, a backslash is an escape only before a quote or a backslash, so that Windows paths
// stay whole. Modrinth App follows the POSIX shell, which has escapes outside of quotes too, but none in single quotes.
inline std::vector<Argument> split(const std::string& command, bool isPosix = false, const std::string& quotes = "\"'") {
    std::vector<Argument> arguments;
    for (size_t i = 0; i < command.size();) {
        if (isSpace(command[i])) {
            ++i;
            continue;
        }
        Argument argument{i, i, {}};
        char quote = 0;
        for (; i < command.size() && (quote || !isSpace(command[i])); ++i) {
            const char c = command[i], next = i + 1 < command.size() ? command[i + 1] : 0;
            const bool canEscape = quote ? next == quote || next == '\\' : isSpace(next) || next == '"' || next == '\'' || next == '\\';
            if (c == '\\' && canEscape && (isPosix ? quote != '\'' : quote != 0)) argument.value += command[++i];
            else if (c == quote) quote = 0;
            else if (!quote && quotes.find(c) != std::string::npos) quote = c;
            else argument.value += c;
        }
        argument.end = i;
        arguments.push_back(argument);
    }
    return arguments;
}

inline std::string fileName(const std::string& path) { return lower(path.substr(path.find_last_of("/\\") + 1)); }
inline bool isOurs(const Argument& argument) { return fileName(argument.value) == FILE_NAME; }

inline bool contains(const std::string& command, bool isPosix = false, const std::string& quotes = "\"'") {
    for (const auto& argument : split(command, isPosix, quotes))
        if (isOurs(argument)) return true;
    return false;
}

// What the player's own wrapper command is.
inline std::string without(std::string command, bool isPosix = false, const std::string& quotes = "\"'") {
    const auto arguments = split(command, isPosix, quotes);
    for (auto argument = arguments.rbegin(); argument != arguments.rend(); ++argument) {
        if (!isOurs(*argument)) continue;
        size_t begin = argument->begin;
        while (begin > 0 && isSpace(command[begin - 1])) --begin;
        command.erase(begin, argument->end - begin);
    }
    return trim(command);
}

inline std::string with(const std::string& command, const std::string& path, bool isPosix = false) {
    const auto own = without(command, isPosix);
    return (own.empty() ? "" : own + " ") + "\"" + path + "\"";
}

// ATLauncher splits at white space and has no quotes. Double quotes are read here, because a player can have written our path in
// them. An apostrophe is a part of the path.
constexpr const char* AT_LAUNCHER_QUOTES = "\"";

inline std::vector<std::string> words(const std::string& command) {
    std::vector<std::string> result;
    std::string word;
    for (const char c : command + " ") {
        if (!isSpace(c)) {
            word += c;
        } else if (!word.empty()) {
            result.push_back(word);
            word.clear();
        }
    }
    return result;
}

inline std::string join(const std::vector<std::string>& words) {
    std::string result;
    for (const auto& word : words) result += (result.empty() ? "" : " ") + word;
    return result;
}

inline bool containsInAtLauncher(const std::string& command) {
    if (contains(command, false, AT_LAUNCHER_QUOTES)) return true;
    for (const auto& word : words(command))
        if (contains(word, false, AT_LAUNCHER_QUOTES)) return true;
    return false;
}

inline std::string withoutInAtLauncher(const std::string& command) {
    std::vector<std::string> result;
    for (const auto& word : words(without(command, false, AT_LAUNCHER_QUOTES)))
        if (!contains(word, false, AT_LAUNCHER_QUOTES)) result.push_back(word);
    return join(result);
}

// ATLauncher puts Java and its arguments in place of %command%, or at the end. For %"command"% it makes one argument of them.
inline std::string withInAtLauncher(const std::string& command, const std::string& path) {
    if (command.find("%\"command\"%") != std::string::npos) throw Unsupported(Unsupported::Problem::Script);
    auto result = words(withoutInAtLauncher(command));
    auto place = result.begin();
    while (place != result.end() && *place != "%command%") ++place;
    result.insert(place, path);
    return join(result);
}

// Whether a pre-launch command starts the installer, as installers of older versions set it up.
inline bool isOurPreLaunch(const std::string& command, const std::string& brand, bool isPosix = false) {
    const auto isInstaller = [&](const Argument& argument) {
        const auto name = fileName(argument.value), extension = name.size() > 4 ? name.substr(name.size() - 4) : "";
        return name.rfind(lower(brand), 0) == 0 && (extension == ".exe" || extension == ".jar");
    };
    const auto arguments = split(command, isPosix);
    for (size_t i = 0; i < arguments.size(); ++i)
        if ((i == 0 || lower(arguments[i - 1].value) == "-jar") && isInstaller(arguments[i])) return true;
    return false;
}
} // namespace WrapperCommand
