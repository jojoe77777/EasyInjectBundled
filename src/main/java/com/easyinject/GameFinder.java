package com.easyinject;

import com.easyinject.ProcessUtils.ProcessEntry;
import com.sun.jna.platform.win32.Shell32Util;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/** Finds the JVM of this instance's game, and logs once per Java process why it is not the game. */
final class GameFinder {
    // The clock can be set back a little during the launch. After a larger correction the launch seems to be in the
    // future, and then the times say nothing.
    private static final long LAUNCH_TOLERANCE_MS = 2000;

    private final Set<String> targetDirs;
    private final String instId;
    private final long launchTime;
    private final Consumer<String> log;
    private final int ourPid = ProcessUtils.getCurrentProcessId();
    private final int ourParentPid = ProcessUtils.getParentProcessId(ourPid);
    private final Set<Integer> rejected = new HashSet<Integer>(); // these do not become the game later
    private final Map<Integer, String> logged = new HashMap<Integer, String>();
    private long gameCreated;

    /** launchTime is when the pre-launch command started, as a FILETIME, or 0 if it is not known. */
    GameFinder(Set<String> targetDirs, String instId, long launchTime, Consumer<String> log) {
        this.targetDirs = targetDirs;
        this.instId = instId;
        this.launchTime = launchTime;
        this.log = log;
    }

    int javaProcessCount() {
        return logged.size();
    }

    /** From now on, look for the JVM in which a mod restarts the game that was created at the given time. */
    void lookForRestart(long gameCreated) {
        this.gameCreated = gameCreated;
        rejected.clear(); // The new JVM can already run, and is recognized in another way.
    }

    /** Looks once and returns the game's process ID, or 0. */
    int find() {
        List<ProcessEntry> processes = ProcessUtils.snapshotProcesses();
        List<ProcessEntry> java = new ArrayList<ProcessEntry>();
        Set<Integer> javaIds = new HashSet<Integer>();
        for (ProcessEntry process : processes) {
            if (ProcessUtils.isJavaExecutable(process.exeName)) {
                java.add(process);
                javaIds.add(process.processId);
            }
        }
        // The wait can last long enough for the game to be given the ID of a process checked earlier.
        rejected.retainAll(javaIds);
        logged.keySet().retainAll(javaIds);

        for (ProcessEntry process : java) {
            int processId = process.processId;
            if (rejected.contains(processId)) {
                continue;
            }
            if (gameCreated != 0) {
                Long created = ProcessUtils.getProcessCreationTime(processId);
                if (created == null || created <= gameCreated) {
                    continue;
                }
            }
            String reason = reasonToSkip(processes, processId);
            if (reason == null) {
                log.accept("Found matching process: PID " + processId + " (" + process.exeName + "), Java layout: "
                    + ProcessUtils.classifyJavaExecutable(processId));
                return processId;
            }
            if (!reason.equals(logged.put(processId, reason))) {
                log.accept("PID " + processId + " (" + process.exeName + ") skipped: " + reason);
            }
        }
        return 0;
    }

    private String reasonToSkip(List<ProcessEntry> processes, int processId) {
        if (processId == ourPid) {
            return "this watcher process";
        }
        // Our parent has usually exited by now, so the game may have been given its process ID.
        if (ourParentPid != 0 && processId == ourParentPid && ProcessUtils.isChildOf(ourPid, ourParentPid)) {
            return "the process that started this watcher";
        }
        // A process that is just being created can give an empty command line or folder, so these are read again.
        String commandLine = ProcessUtils.getProcessCommandLine(processId);
        if (commandLine.isEmpty()) {
            return "its command line cannot be read yet";
        }
        // Checked before the folder, which cannot be read correctly for a 32-bit process.
        if (ProcessUtils.is32BitProcess(processId) && Main.isLikelyMinecraftCommandLine(commandLine)) {
            return reject(processId, "a game that runs on 32-bit Java, which is not supported. "
                + "Choose a 64-bit Java in the launcher");
        }
        String folder = ProcessUtils.getProcessWorkingDirectory(processId);
        if (folder.trim().isEmpty()) {
            return "its folder cannot be read yet";
        }
        if (!Main.isTargetDirectory(targetDirs, folder)) {
            return reject(processId, "it runs in another folder, '" + folder + "'");
        }
        String processInstId = ProcessUtils.getProcessEnvVar(processId, "INST_ID");
        if (!instId.isEmpty() && !processInstId.isEmpty() && !instId.equals(processInstId)) {
            return reject(processId, "INST_ID mismatch");
        }
        // A first JVM that is not supported can still restart the game in one that is.
        if (!isRestartedGame(commandLine, folder) && (gameCreated != 0 || !Main.isLikelyMinecraftCommandLine(commandLine))) {
            return reject(processId, "not a Minecraft-like JVM command line");
        }
        Long created = ProcessUtils.getProcessCreationTime(processId);
        if (launchTime != 0 && ProcessUtils.ageMs(launchTime) >= 0 && created != null
            && created < launchTime - LAUNCH_TOLERANCE_MS * 10_000) {
            return reject(processId, "an older game of this instance is still running. It started "
                + (launchTime - created) / 10_000_000 + " s before this launch");
        }
        ProcessEntry child = ProcessUtils.findJvmChild(processes, processId);
        if (child != null) {
            return "it started PID " + child.processId + " (" + child.exeName + "), which can be the real JVM";
        }
        if (ProcessUtils.isPendingJavaShim(processId)) {
            return "a Java launcher shim; waiting for its JVM";
        }
        return null;
    }

    private String reject(int processId, String reason) {
        rejected.add(processId);
        return reason;
    }

    /**
     * Stricter than for the launcher's own process, because mods also start helper tools in the game folder:
     * the main class must be the game's, and it must have been given the player's access token.
     */
    static boolean isRestartedGame(String commandLine, String folder) {
        List<String> args = new ArrayList<String>(Arrays.asList(Shell32Util.CommandLineToArgv(commandLine)));
        // lwjgl3ify passes the whole command in an argument file.
        for (int i = 1; i < args.size(); i++) {
            if (args.get(i).startsWith("@")) {
                List<String> read = readArgumentFile(args.remove(i).substring(1), folder);
                args.addAll(i, read);
                i += read.size() - 1;
            }
        }
        String main = mainClass(args);
        if (main == null) {
            return false;
        }
        main = main.toLowerCase(Locale.ROOT);
        if (main.equals("org.prismlauncher.entrypoint") || main.equals("org.multimc.entrypoint")) {
            return true; // These get the token through their standard input.
        }
        boolean hasToken = false;
        for (String arg : args) {
            hasToken |= arg.equalsIgnoreCase("--accessToken");
        }
        return hasToken && Main.isMinecraftMainClass(main);
    }

    static String mainClass(String commandLine) {
        return mainClass(Arrays.asList(Shell32Util.CommandLineToArgv(commandLine)));
    }

    /** The class that a java command runs, or null for a JAR or an unknown form. The first argument is java itself. */
    static String mainClass(List<String> args) {
        Set<String> withValue = new HashSet<String>(Arrays.asList("-cp", "-classpath", "--class-path", "-p",
            "--module-path", "--upgrade-module-path", "--add-modules", "--limit-modules", "--add-reads",
            "--add-exports", "--add-opens", "--patch-module", "--enable-native-access"));
        for (int i = 1; i < args.size(); i++) {
            String arg = args.get(i);
            if (withValue.contains(arg)) {
                i++;
            } else if (arg.equals("-m") || arg.equals("--module")) {
                String module = i + 1 < args.size() ? args.get(i + 1) : "";
                return module.contains("/") ? module.substring(module.indexOf('/') + 1) : null;
            } else if (arg.equals("-jar")) {
                return null;
            } else if (!arg.startsWith("-")) {
                return arg;
            }
        }
        return null;
    }

    private static List<String> readArgumentFile(String name, String folder) {
        File file = new File(name);
        if (!file.isAbsolute()) {
            file = new File(folder, name);
        }
        try {
            if (file.isFile() && file.length() < 1024 * 1024) {
                // The names looked for here are ASCII, so the code page of the file does not matter.
                return parseArgumentFile(new String(Files.readAllBytes(file.toPath()), StandardCharsets.ISO_8859_1));
            }
        } catch (IOException | RuntimeException e) {
            // Treated like a file without arguments.
        }
        return new ArrayList<String>();
    }

    /** The format that the java command reads: words, "quoted \\ text" and # comments. */
    static List<String> parseArgumentFile(String text) {
        List<String> args = new ArrayList<String>();
        StringBuilder arg = null;
        char quote = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                } else {
                    arg.append(c == '\\' && i + 1 < text.length() ? text.charAt(++i) : c);
                }
            } else if (Character.isWhitespace(c)) {
                if (arg != null) args.add(arg.toString());
                arg = null;
            } else if (c == '#' && arg == null) {
                while (i + 1 < text.length() && text.charAt(i + 1) != '\n') i++;
            } else {
                if (arg == null) arg = new StringBuilder();
                if (c == '"' || c == '\'') quote = c; else arg.append(c);
            }
        }
        if (arg != null) args.add(arg.toString());
        return args;
    }
}
