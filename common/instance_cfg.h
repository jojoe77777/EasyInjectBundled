#pragma once

#include "replaced_command.h"
#include "wrapper_command.h"
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// The settings files of Prism Launcher and MultiMC: instance.cfg, and prismlauncher.cfg or multimc.cfg for all instances.
// Prism writes them with Qt, which has quotes and \x escapes. MultiMC writes plain lines in UTF-8.
namespace InstanceCfg {
using Lines = std::vector<std::string>;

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
    if (equals == std::string::npos) return {};
    const auto name = normalized(text.substr(0, equals));
    return name == "OverrideLaunchCmd" ? "OverrideCommands" : name; // Its old name.
}

inline std::string rawValue(const std::string& line) {
    const auto text = normalized(line);
    return normalized(text.substr(text.find('=') + 1));
}

// ---- Values ---------------------------------------------------------------------------------------------------------

inline int hexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

inline void appendUtf8(std::string& text, uint32_t c) {
    const auto add = [&](uint32_t byte) { text += static_cast<char>(byte); };
    if (c < 0x80) return add(c);
    if (c < 0x800) {
        add(0xc0 | c >> 6);
    } else {
        if (c < 0x10000) {
            add(0xe0 | c >> 12);
        } else {
            add(0xf0 | c >> 18);
            add(0x80 | (c >> 12 & 0x3f));
        }
        add(0x80 | (c >> 6 & 0x3f));
    }
    add(0x80 | (c & 0x3f));
}

// Reads one character. A byte that is not UTF-8 counts as a character of its own.
inline uint32_t nextCharacter(const std::string& text, size_t& i) {
    const auto first = static_cast<unsigned char>(text[i++]);
    const int more = first >= 0xf0 ? 3 : first >= 0xe0 ? 2 : first >= 0xc0 ? 1 : 0;
    if (more == 0 || i + more > text.size()) return first;
    uint32_t c = first & (0x3f >> more);
    for (int n = 0; n < more; ++n) c = c << 6 | (static_cast<unsigned char>(text[i++]) & 0x3f);
    return c;
}

constexpr char ESCAPES[] = "abfnrtv\"'?\\", ESCAPED[] = "\a\b\f\n\r\t\v\"'?\\";

inline std::string decodeQt(const std::string& raw) {
    std::string text;
    uint32_t high = 0; // The first half of a character that Qt writes as two.
    bool isQuoted = false;
    for (size_t i = 0; i < raw.size();) {
        const char c = raw[i++];
        if (c == '"') {
            isQuoted = !isQuoted;
        } else if (c == ';' && !isQuoted) {
            break; // A comment
        } else if (c != '\\') {
            text += c;
        } else if (i < raw.size()) {
            const char escape = raw[i++];
            const auto known = std::string(ESCAPES).find(escape);
            if (known != std::string::npos) {
                text += ESCAPED[known];
            } else if (escape == 'x') {
                uint32_t value = 0;
                for (; i < raw.size() && hexDigit(raw[i]) >= 0; ++i) value = (value << 4 | hexDigit(raw[i])) & 0xffff;
                if (value >= 0xd800 && value < 0xdc00) {
                    high = value;
                    continue;
                }
                const bool isSecondHalf = high && value >= 0xdc00 && value < 0xe000;
                appendUtf8(text, isSecondHalf ? 0x10000 + ((high - 0xd800) << 10) + (value - 0xdc00) : value);
            }
        }
        high = 0;
    }
    return text;
}

// Qt reads all hexadecimal digits after \x as part of the escape, so a digit that follows one is written as an escape too.
inline std::string encodeQt(const std::string& text) {
    std::string raw = "\"";
    bool afterHex = false;
    const auto addHex = [&](uint32_t unit) {
        std::string digits;
        do digits.insert(digits.begin(), "0123456789abcdef"[unit & 15]);
        while (unit >>= 4);
        raw += "\\x" + digits;
        afterHex = true;
    };
    for (size_t i = 0; i < text.size();) {
        const uint32_t c = nextCharacter(text, i);
        if (c >= 0x10000) {
            addHex(0xd800 + ((c - 0x10000) >> 10));
            addHex(0xdc00 + ((c - 0x10000) & 0x3ff));
            continue;
        }
        const char ascii = c < 127 ? static_cast<char>(c) : 0;
        const auto control = ascii && c < 32 ? std::string(ESCAPED).find(ascii) : std::string::npos;
        if (!ascii || (c < 32 && control == std::string::npos) || (afterHex && hexDigit(ascii) >= 0)) {
            addHex(c);
            continue;
        }
        afterHex = false;
        if (c < 32 || ascii == '"' || ascii == '\\') raw += '\\';
        raw += c < 32 ? ESCAPES[control] : ascii;
    }
    return raw + "\"";
}

inline std::string decodePlain(const std::string& raw) {
    std::string text;
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '#') break; // A comment
        if (raw[i] != '\\') text += raw[i];
        else if (++i < raw.size()) text += raw[i] == 'n' ? '\n' : raw[i] == 't' ? '\t' : raw[i];
    }
    return normalized(text);
}

inline std::string encodePlain(const std::string& text) {
    std::string raw;
    for (const char c : text) {
        if (c == '\\' || c == '"' || c == '#') raw += '\\';
        if (c == '\n') raw += "\\n";
        else if (c == '\t') raw += "\\t";
        else raw += c;
    }
    return raw;
}

// ---- Lines ----------------------------------------------------------------------------------------------------------

// Calls the function with the index of each line, and whether it belongs to the settings that the launcher uses.
template <class F> void forEachLine(const Lines& lines, F function) {
    bool isGeneral = true;
    for (size_t i = 0; i < lines.size(); ++i) {
        const auto text = normalized(lines[i]);
        if (text.size() > 1 && text.front() == '[' && text.back() == ']') isGeneral = text == "[General]";
        function(i, isGeneral);
    }
}

// The value as it is in the file.
inline std::optional<std::string> raw(const Lines& lines, const std::string& name) {
    std::optional<std::string> value;
    forEachLine(lines, [&](size_t i, bool isGeneral) {
        if (isGeneral && key(lines[i]) == name) value = rawValue(lines[i]);
    });
    return value;
}

inline bool isQt(const Lines& lines) { return raw(lines, "ConfigVersion").has_value(); }

inline std::optional<std::string> value(const Lines& lines, const std::string& name) {
    const auto text = raw(lines, name);
    if (!text) return {};
    return isQt(lines) ? decodeQt(*text) : decodePlain(*text);
}

// Puts the line in the place of the old one, or first. No value removes the line.
inline void set(Lines& lines, const std::string& name, const std::optional<std::string>& value) {
    if (value && InstanceCfg::value(lines, name) == value) return;
    std::vector<size_t> old;
    size_t insertion = std::string::npos;
    forEachLine(lines, [&](size_t i, bool isGeneral) {
        if (isGeneral && key(lines[i]) == name) old.push_back(i);
        if (insertion == std::string::npos && normalized(lines[i]) == "[General]") insertion = i + 1;
    });
    if (value) {
        const bool isWord = value->empty() || name == "OverrideCommands";
        const auto line = name + "=" + (isWord ? *value : isQt(lines) ? encodeQt(*value) : encodePlain(*value));
        if (!old.empty()) {
            lines[old.back()] = line;
            old.pop_back();
        } else {
            if (insertion == std::string::npos) {
                std::string header = "[General]";
                if (!lines.empty() && lines.front().compare(0, 3, "\xEF\xBB\xBF") == 0) {
                    lines.front().erase(0, 3);
                    header.insert(0, "\xEF\xBB\xBF");
                }
                lines.insert(lines.begin(), header);
                insertion = 1;
            }
            lines.insert(lines.begin() + insertion, line);
        }
    }
    for (auto i = old.rbegin(); i != old.rend(); ++i) lines.erase(lines.begin() + *i);
}

// ---- Commands -------------------------------------------------------------------------------------------------------

inline const char* const COMMANDS[] = {"PostExitCommand", "PreLaunchCommand", "PreLoadCommand", "WrapperCommand"};

inline bool overridesCommands(const Lines& lines) {
    const auto value = WrapperCommand::lower(InstanceCfg::value(lines, "OverrideCommands").value_or(""));
    return !value.empty() && value != "false" && value != "0";
}

// Whether the launcher starts this instance with our wrapper command.
inline bool usesWrapper(const Lines& lines, const Lines& launcher) {
    const auto own = overridesCommands(lines) ? value(lines, "WrapperCommand") : std::nullopt;
    return WrapperCommand::contains(own ? *own : value(launcher, "WrapperCommand").value_or(""));
}

// Older versions could write their command into another section, where Prism ignores it.
inline bool removeMisplaced(Lines& lines, const std::string& brand) {
    const bool isQt = InstanceCfg::isQt(lines);
    std::vector<bool> isRemoved(lines.size());
    bool isFound = false;
    forEachLine(lines, [&](size_t i, bool isGeneral) {
        const auto name = key(lines[i]);
        if (isGeneral || (name != "PreLaunchCommand" && name != "WrapperCommand")) return;
        const auto command = isQt ? decodeQt(rawValue(lines[i])) : decodePlain(rawValue(lines[i]));
        isRemoved[i] = name == "WrapperCommand" ? WrapperCommand::contains(command) : WrapperCommand::isOurPreLaunch(command, brand);
        isFound |= isRemoved[i];
    });
    if (!isFound) return false;
    Lines kept;
    forEachLine(lines, [&](size_t i, bool isGeneral) {
        if (!isRemoved[i] && (isGeneral || key(lines[i]) != "OverrideCommands")) kept.push_back(lines[i]);
    });
    lines = kept;
    return true;
}

inline ReplacedCommand::Current currentWrapper(const Lines& lines) {
    const auto own = value(lines, "WrapperCommand");
    if (!own || !overridesCommands(lines)) return {};
    const auto rest = WrapperCommand::without(*own);
    if (rest.empty() && WrapperCommand::contains(*own)) return {{}, true};
    return {rest};
}

// The launcher takes a command from its own settings while the instance does not override the commands, or has no line for that one.
inline Lines install(Lines lines, const Lines& launcher, const std::string& path, const std::string& brand) {
    removeMisplaced(lines, brand);
    const bool overrides = overridesCommands(lines);
    if (!overrides) set(lines, "OverrideCommands", "true");
    for (const std::string name : COMMANDS) {
        const auto general = value(launcher, name);
        auto command = overrides ? value(lines, name) : general;
        const auto isOldCommand = [&] { return name == "PreLaunchCommand" && command && WrapperCommand::isOurPreLaunch(*command, brand); };
        if (isOldCommand()) command = general;
        if (isOldCommand()) command = "";
        if (name == "WrapperCommand") command = WrapperCommand::forPath(path);
        set(lines, name, command);
    }
    return lines;
}

// replaced is the wrapper command that the instance had before the installation, if any.
inline Lines uninstall(const Lines& original, const Lines& launcher, const std::string& brand, const std::optional<std::string>& replaced = {}) {
    auto lines = original;
    bool isFound = removeMisplaced(lines, brand);
    const auto wrapper = value(lines, "WrapperCommand"), preLaunch = value(lines, "PreLaunchCommand");
    if (wrapper && WrapperCommand::contains(*wrapper)) {
        isFound = true;
        std::optional<std::string> own = WrapperCommand::without(*wrapper);
        if (own->empty()) own = replaced;
        // An empty one hides the command in the settings of the launcher. Without that, ours could still start from there.
        if (!own && WrapperCommand::contains(value(launcher, "WrapperCommand").value_or(""))) own = "";
        set(lines, "WrapperCommand", own);
    }
    if (preLaunch && WrapperCommand::isOurPreLaunch(*preLaunch, brand)) {
        isFound = true;
        set(lines, "PreLaunchCommand", std::nullopt);
    }
    if (!isFound || !overridesCommands(lines)) return lines;

    for (const auto* name : COMMANDS) {
        const auto general = value(launcher, name).value_or("");
        if (value(lines, name).value_or(general) != general) return lines;
    }
    // Without commands of its own, the instance uses those of the launcher again, also when the player changes them later.
    set(lines, "OverrideCommands", std::nullopt);
    for (const auto* name : COMMANDS) set(lines, name, std::nullopt);
    return lines;
}
} // namespace InstanceCfg
