package com.easyinject;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The settings files of Prism Launcher and MultiMC: instance.cfg, and prismlauncher.cfg or multimc.cfg for all instances.
 * Prism writes them with Qt, which has quotes and \\x escapes. MultiMC writes plain lines in UTF-8. Keep in step with
 * common/instance_cfg.h.
 */
final class InstanceCfg {
    private static final String[] COMMANDS = { "PostExitCommand", "PreLaunchCommand", "PreLoadCommand", "WrapperCommand" };

    private InstanceCfg() {}

    private static String normalized(String line) {
        String text = line.trim();
        return text.startsWith("\uFEFF") ? text.substring(1).trim() : text;
    }

    /** The section that starts in this line, or null. */
    private static String section(String line) {
        String text = normalized(line);
        return text.length() > 1 && text.startsWith("[") && text.endsWith("]") ? text : null;
    }

    private static String key(String line) {
        String text = normalized(line);
        int equals = text.indexOf('=');
        String name = equals < 0 ? "" : text.substring(0, equals).trim();
        return name.equals("OverrideLaunchCmd") ? "OverrideCommands" : name; // Its old name.
    }

    private static String rawValue(String line) {
        return line.substring(line.indexOf('=') + 1).trim();
    }

    // ---- Values ----

    private static final String ESCAPES = "abfnrtv\"'?\\";
    private static final String ESCAPED = "\u0007\b\f\n\r\t\u000b\"'?\\";

    private static boolean isHexDigit(char c) {
        return c < 0x7f && Character.digit(c, 16) >= 0;
    }

    static String decodeQt(String raw) {
        StringBuilder text = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < raw.length();) {
            char c = raw.charAt(i++);
            if (c == '"') {
                quoted = !quoted;
            } else if (c == ';' && !quoted) {
                break; // A comment
            } else if (c != '\\') {
                text.append(c);
            } else if (i < raw.length()) {
                char escape = raw.charAt(i++);
                int known = ESCAPES.indexOf(escape);
                if (known >= 0) {
                    text.append(ESCAPED.charAt(known));
                } else if (escape == 'x') {
                    int value = 0;
                    for (; i < raw.length() && isHexDigit(raw.charAt(i)); i++) value = value << 4 | Character.digit(raw.charAt(i), 16);
                    text.append((char) value);
                }
            }
        }
        return text.toString();
    }

    /** Qt reads all hexadecimal digits after \\x as part of the escape, so a digit that follows one is written as an escape too. */
    static String encodeQt(String text) {
        StringBuilder raw = new StringBuilder("\"");
        boolean afterHex = false;
        for (char c : text.toCharArray()) {
            int control = c < 0x20 || c == '"' || c == '\\' ? ESCAPED.indexOf(c) : -1;
            if (control < 0 && (c < 0x20 || c > 0x7e || (afterHex && isHexDigit(c)))) {
                raw.append("\\x").append(Integer.toHexString(c));
                afterHex = true;
            } else {
                if (control >= 0) raw.append('\\').append(ESCAPES.charAt(control));
                else raw.append(c);
                afterHex = false;
            }
        }
        return raw.append('"').toString();
    }

    private static String decodePlain(String raw) {
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '#') break; // A comment
            if (c != '\\') {
                text.append(c);
            } else if (++i < raw.length()) {
                c = raw.charAt(i);
                text.append(c == 'n' ? '\n' : c == 't' ? '\t' : c);
            }
        }
        return text.toString().trim();
    }

    private static String encodePlain(String text) {
        return text.replace("\\", "\\\\").replace("\"", "\\\"").replace("#", "\\#").replace("\n", "\\n").replace("\t", "\\t");
    }

    // ---- Lines ----

    private interface LineVisitor {
        /** general: whether the line belongs to the settings that the launcher uses. */
        void visit(String line, boolean general);
    }

    private static void forEachLine(List<String> lines, LineVisitor visitor) {
        boolean general = true;
        for (String line : lines) {
            String section = section(line);
            if (section != null) general = section.equals("[General]");
            visitor.visit(line, general);
        }
    }

    /** As it is in the file, or null. */
    private static String raw(List<String> lines, String name) {
        String[] value = new String[1];
        forEachLine(lines, (line, general) -> {
            if (general && key(line).equals(name)) value[0] = rawValue(line);
        });
        return value[0];
    }

    /** The key by which Prism's format is recognized. MultiMC keeps it in an instance that comes from Prism, but writes its own format. */
    static List<String> withoutConfigVersion(List<String> lines) {
        return set(lines, "ConfigVersion", null);
    }

    static boolean isQt(List<String> lines) {
        return raw(lines, "ConfigVersion") != null;
    }

    static String value(List<String> lines, String name) {
        String raw = raw(lines, name);
        return raw == null ? null : isQt(lines) ? decodeQt(raw) : decodePlain(raw);
    }

    private static String value(List<String> lines, String name, String otherwise) {
        String value = value(lines, name);
        return value == null ? otherwise : value;
    }

    /** Puts the line in the place of the old one, or first. Null removes the line. */
    private static List<String> set(List<String> lines, String name, String value) {
        if (value != null && value.equals(value(lines, name))) return lines;
        List<String> updated = new ArrayList<String>();
        int[] old = { -1 };
        forEachLine(lines, (line, general) -> {
            if (general && key(line).equals(name)) old[0] = updated.size();
            else updated.add(line);
        });
        if (value == null) return updated;

        boolean word = value.isEmpty() || name.equals("OverrideCommands");
        String line = name + "=" + (word ? value : isQt(lines) ? encodeQt(value) : encodePlain(value));
        if (old[0] >= 0) {
            updated.add(old[0], line);
            return updated;
        }
        for (int i = 0; i < updated.size(); i++) {
            if ("[General]".equals(section(updated.get(i)))) {
                updated.add(i + 1, line);
                return updated;
            }
        }
        // A sectionless file's existing keys also belong to General.
        String header = "[General]";
        if (!updated.isEmpty() && updated.get(0).startsWith("\uFEFF")) {
            updated.set(0, updated.get(0).substring(1));
            header = "\uFEFF" + header;
        }
        updated.add(0, header);
        updated.add(1, line);
        return updated;
    }

    // ---- Commands ----

    static boolean overridesCommands(List<String> lines) {
        String value = value(lines, "OverrideCommands", "").toLowerCase(Locale.ROOT);
        return !value.isEmpty() && !value.equals("false") && !value.equals("0");
    }

    /** Whether the launcher starts this instance with our wrapper command. An empty line of the instance hides that of the launcher. */
    static boolean usesWrapper(List<String> lines, List<String> launcher) {
        String general = value(launcher, "WrapperCommand", "");
        return WrapperCommand.contains(overridesCommands(lines) ? value(lines, "WrapperCommand", general) : general, false);
    }

    /** Older versions could write their command into another section, where Prism ignores it. Returns the same list if not. */
    private static List<String> withoutMisplaced(List<String> lines, String brand) {
        boolean qt = isQt(lines);
        List<String> kept = new ArrayList<String>();
        boolean[] found = new boolean[1];
        forEachLine(lines, (line, general) -> {
            String name = key(line);
            boolean ours = false;
            if (!general && (name.equals("PreLaunchCommand") || name.equals("WrapperCommand"))) {
                String command = qt ? decodeQt(rawValue(line)) : decodePlain(rawValue(line));
                ours = name.equals("WrapperCommand") ? WrapperCommand.contains(command, false)
                    : WrapperCommand.isOldPreLaunch(command, brand, false);
                found[0] |= ours;
            }
            if (!ours && (general || !name.equals("OverrideCommands"))) kept.add(line);
        });
        return found[0] ? kept : lines;
    }

    /** What an installation is about to replace. */
    static ReplacedCommand currentWrapper(List<String> lines) {
        String command = value(lines, "WrapperCommand");
        if (command == null || !overridesCommands(lines)) return new ReplacedCommand(null, false);
        String own = WrapperCommand.without(command, false);
        boolean isOurs = own.isEmpty() && WrapperCommand.contains(command, false);
        return new ReplacedCommand(isOurs ? null : own, isOurs);
    }

    /**
     * The launcher takes a command from its own settings while the instance does not override the commands, or has no line for
     * that one. launcher has the lines of prismlauncher.cfg or multimc.cfg.
     */
    static List<String> install(List<String> original, List<String> launcher, String path, String brand) {
        List<String> lines = withoutMisplaced(original, brand);
        boolean overrides = overridesCommands(lines);
        if (!overrides) lines = set(lines, "OverrideCommands", "true");
        for (String name : COMMANDS) {
            String general = value(launcher, name);
            String command = overrides ? value(lines, name) : general;
            if (name.equals("PreLaunchCommand")) {
                if (isOldPreLaunch(command, brand)) command = general;
                if (isOldPreLaunch(command, brand)) command = "";
            } else if (name.equals("WrapperCommand")) {
                command = WrapperCommand.forPath(path);
            }
            lines = set(lines, name, command);
        }
        return lines;
    }

    private static boolean isOldPreLaunch(String command, String brand) {
        return command != null && WrapperCommand.isOldPreLaunch(command, brand, false);
    }

    /** replaced is the wrapper command that the instance had before the installation, or null. */
    static List<String> uninstall(List<String> original, List<String> launcher, String brand, String replaced) {
        List<String> lines = withoutMisplaced(original, brand);
        boolean found = lines != original;
        String wrapper = value(lines, "WrapperCommand", "");
        if (WrapperCommand.contains(wrapper, false)) {
            found = true;
            String own = WrapperCommand.without(wrapper, false);
            if (own.isEmpty()) own = replaced;
            // An empty one hides the command in the settings of the launcher. Without that, ours could still start from there.
            if (own == null && WrapperCommand.contains(value(launcher, "WrapperCommand", ""), false)) own = "";
            lines = set(lines, "WrapperCommand", own);
        }
        if (isOldPreLaunch(value(lines, "PreLaunchCommand"), brand)) {
            found = true;
            lines = set(lines, "PreLaunchCommand", null);
        }
        if (!found || !overridesCommands(lines)) return lines;

        for (String name : COMMANDS) {
            String general = value(launcher, name, "");
            if (!value(lines, name, general).equals(general)) return lines;
        }
        // Without commands of its own, the instance uses those of the launcher again, also when the player changes them later.
        lines = set(lines, "OverrideCommands", null);
        for (String name : COMMANDS) lines = set(lines, name, null);
        return lines;
    }
}
