package com.easyinject;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Edits the text of wrapper commands and pre-launch commands. Keep in step with common/wrapper_command.h.
 * A launcher runs "&lt;wrapper command&gt; &lt;java&gt; &lt;arguments&gt;". Ours is the last argument, so that Java follows directly.
 */
final class WrapperCommand {
    static final String FILE_NAME = "toolscreen-wrapper.exe";
    private static final String QUOTES = "\"'";

    private static final class Argument {
        final int begin;
        final int end; // With the quotes.
        final String value;

        Argument(int begin, int end, String value) {
            this.begin = begin;
            this.end = end;
            this.value = value;
        }
    }

    private WrapperCommand() {
    }

    private static boolean isSpace(char c) {
        return c == ' ' || (c >= '\t' && c <= '\r');
    }

    /**
     * Both kinds of quotes join words. In quotes, a backslash is an escape only before a quote or a backslash, so that Windows
     * paths stay whole. Modrinth App follows the POSIX shell, which has escapes outside of quotes too, but none in single quotes.
     */
    private static List<Argument> split(String command, boolean posix, String quotes) {
        List<Argument> arguments = new ArrayList<Argument>();
        int i = 0;
        while (i < command.length()) {
            if (isSpace(command.charAt(i))) {
                i++;
                continue;
            }
            int begin = i;
            StringBuilder value = new StringBuilder();
            char quote = 0;
            for (; i < command.length() && (quote != 0 || !isSpace(command.charAt(i))); i++) {
                char c = command.charAt(i);
                char next = i + 1 < command.length() ? command.charAt(i + 1) : 0;
                boolean canEscape = quote != 0 ? next == quote || next == '\\'
                    : isSpace(next) || next == '"' || next == '\'' || next == '\\';
                if (c == '\\' && canEscape && (posix ? quote != '\'' : quote != 0)) {
                    value.append(next);
                    i++;
                } else if (quote != 0 && c == quote) {
                    quote = 0;
                } else if (quote == 0 && quotes.indexOf(c) >= 0) {
                    quote = c;
                } else {
                    value.append(c);
                }
            }
            arguments.add(new Argument(begin, i, value.toString()));
        }
        return arguments;
    }

    private static String fileName(String path) {
        return path.substring(Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\')) + 1).toLowerCase(Locale.ROOT);
    }

    static boolean contains(String command, boolean posix) {
        return contains(split(command, posix, QUOTES));
    }

    private static boolean contains(List<Argument> arguments) {
        for (Argument argument : arguments) {
            if (fileName(argument.value).equals(FILE_NAME)) return true;
        }
        return false;
    }

    /** What the player's own wrapper command is. */
    static String without(String command, boolean posix) {
        return without(command, split(command, posix, QUOTES));
    }

    private static String without(String command, List<Argument> arguments) {
        StringBuilder rest = new StringBuilder(command);
        for (int i = arguments.size() - 1; i >= 0; i--) {
            Argument argument = arguments.get(i);
            if (!fileName(argument.value).equals(FILE_NAME)) continue;
            int begin = argument.begin;
            while (begin > 0 && isSpace(rest.charAt(begin - 1))) begin--;
            rest.delete(begin, argument.end);
        }
        return rest.toString().trim();
    }

    static String with(String command, String path, boolean posix) {
        String own = without(command, posix);
        return (own.isEmpty() ? "" : own + " ") + "\"" + path + "\"";
    }

    /** ATLauncher splits at white space and has no quotes. Double quotes can only be there because the player wrote them. */
    private static List<Argument> splitInAtLauncher(String command) {
        return split(command, false, "\"");
    }

    static boolean containsInAtLauncher(String command) {
        if (contains(splitInAtLauncher(command))) return true;
        for (String word : command.split("\\s+")) {
            if (contains(splitInAtLauncher(word))) return true;
        }
        return false;
    }

    static String withoutInAtLauncher(String command) {
        return String.join(" ", ownWords(command));
    }

    private static List<String> ownWords(String command) {
        List<String> words = new ArrayList<String>();
        for (String word : without(command, splitInAtLauncher(command)).split("\\s+")) {
            if (!word.isEmpty() && !contains(splitInAtLauncher(word))) words.add(word);
        }
        return words;
    }

    /** ATLauncher puts Java and its arguments in place of %command%, or at the end. */
    static String withInAtLauncher(String command, String path) {
        List<String> words = ownWords(command);
        int place = words.indexOf("%command%");
        words.add(place < 0 ? words.size() : place, path);
        return String.join(" ", words);
    }

    /** ATLauncher makes one argument of Java and its arguments then, for a script. */
    static boolean isScriptInAtLauncher(String command) {
        return command.contains("%\"command\"%");
    }

    /** Whether a pre-launch command starts the installer, as older versions set it up. */
    static boolean isOldPreLaunch(String command, String brand, boolean posix) {
        List<Argument> arguments = split(command, posix, QUOTES);
        for (int i = 0; i < arguments.size(); i++) {
            if (i > 0 && !arguments.get(i - 1).value.equalsIgnoreCase("-jar")) continue;
            String name = fileName(arguments.get(i).value);
            if (name.startsWith(brand.toLowerCase(Locale.ROOT)) && (name.endsWith(".exe") || name.endsWith(".jar"))) return true;
        }
        return false;
    }
}
