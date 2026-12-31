package com.easyinject;

import com.easyinject.InstallerWindows.Failure;
import com.google.gson.JsonObject;
import com.sun.jna.platform.win32.Kernel32;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Collections;
import java.util.List;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Puts the wrapper command into the settings of an instance in place of the one of the player, and takes it out again. Other
 * commands of the player stay. The pre-launch command of older versions goes away.
 */
abstract class WrapperSetup {
    static final class Result {
        static final Result SUCCESS = new Result(true, null);
        static final Result CANCELLED = new Result(false, null);

        final boolean success;
        /** Null if the user cancelled. */
        final Failure failure;

        private Result(boolean success, Failure failure) {
            this.success = success;
            this.failure = failure;
        }

        static Result failed(Failure failure) {
            return new Result(false, failure);
        }

        /** Null is a success. */
        static Result of(Failure failure) {
            return failure == null ? SUCCESS : failed(failure);
        }
    }

    /** Why this instance cannot use a wrapper command, or null. Changes nothing. The folder of the wrapper has to exist. */
    abstract Failure findProblem(File wrapperFolder);

    abstract Result install(File wrapperFolder);

    /** Closes the launcher early if install closes it anyway. */
    Result closeLauncher() {
        return Result.SUCCESS;
    }

    abstract Result uninstall();

    /**
     * Prism, MultiMC or ATLauncher. Null if the folder is not an instance of them.
     *
     * @param closeLaunchers closes Prism and MultiMC, which would write their own copy of the settings back
     * @param closeAtLauncher asks the user to close it, for an installation or not. Returns false if the user cancels.
     */
    static WrapperSetup find(File instanceDir, String brand, Supplier<Result> closeLaunchers, Predicate<Boolean> closeAtLauncher) {
        File instanceCfg = new File(instanceDir, "instance.cfg");
        if (instanceCfg.isFile()) return new Cfg(instanceCfg, brand, closeLaunchers);
        File instanceJson = new File(instanceDir, "instance.json");
        return instanceJson.isFile() && !InstanceJson.isGdLauncher(instanceJson) ? new AtLauncher(instanceJson, brand, closeAtLauncher) : null;
    }

    /** Whether the launcher starts this instance with our wrapper command, which then does the work of the old pre-launch command. */
    static boolean isActive(File instanceDir) {
        try {
            File instanceCfg = new File(instanceDir, "instance.cfg");
            if (instanceCfg.isFile()) {
                return InstanceCfg.usesWrapper(withFormatOfLauncher(readLines(instanceCfg), instanceDir), readLauncherCfg(instanceDir));
            }
            File instanceJson = new File(instanceDir, "instance.json");
            return instanceJson.isFile() && InstanceJson.usesWrapper(readJson(instanceJson), readLauncherJson(instanceDir));
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    /**
     * The path of the wrapper for the settings of a launcher, with forward slashes, or null if it has one of the characters
     * that the launcher cannot take. The short path of the folder can do without them. The file keeps its name, by which it is
     * recognized later.
     */
    static String commandPath(File folder, String forbidden) {
        String path = folder.getAbsolutePath();
        if (containsAny(path, forbidden)) path = shortPath(path);
        return path.isEmpty() || containsAny(path, forbidden) ? null : path.replace('\\', '/') + "/" + WrapperCommand.FILE_NAME;
    }

    private static boolean containsAny(String text, String characters) {
        return text.chars().anyMatch(c -> characters.indexOf(c) >= 0);
    }

    private static String shortPath(String path) {
        try {
            char[] name = new char[32768];
            int length = Kernel32.INSTANCE.GetShortPathName(path, name, name.length);
            return length < name.length ? new String(name, 0, length) : "";
        } catch (LinkageError e) {
            return ""; // JNA is blocked.
        }
    }

    private static List<String> readLines(File file) throws IOException {
        return Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
    }

    private static JsonObject readJson(File file) throws IOException {
        return InstanceJson.parse(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8));
    }

    /** A settings file of the launcher, which has the instances in a folder. */
    private static File launcherFile(File instanceDir, String path) {
        return new File(instanceDir.getAbsoluteFile(), "../../" + path);
    }

    /** The settings of Prism or MultiMC that apply to all instances. */
    private static List<String> readLauncherCfg(File instanceDir) throws IOException {
        for (String name : new String[] { "prismlauncher.cfg", "multimc.cfg" }) {
            File settings = launcherFile(instanceDir, name);
            if (settings.isFile()) return readLines(settings);
        }
        return Collections.emptyList();
    }

    /** The settings of ATLauncher that apply to all instances, or null. */
    private static JsonObject readLauncherJson(File instanceDir) {
        try {
            return readJson(launcherFile(instanceDir, "configs/ATLauncher.json"));
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private static List<String> withFormatOfLauncher(List<String> lines, File instanceDir) {
        boolean multiMc = launcherFile(instanceDir, "multimc.cfg").isFile() && !launcherFile(instanceDir, "prismlauncher.cfg").isFile();
        return multiMc ? InstanceCfg.withoutConfigVersion(lines) : lines;
    }

    private static final class Cfg extends WrapperSetup {
        private final File file;
        private final File instanceDir;
        private final String brand;
        private final Supplier<Result> closeLaunchers;

        Cfg(File file, String brand, Supplier<Result> closeLaunchers) {
            this.file = file;
            this.instanceDir = file.getAbsoluteFile().getParentFile();
            this.brand = brand;
            this.closeLaunchers = closeLaunchers;
        }

        /** Prism expands variables, in quotes too. MultiMC has none. */
        private String path(List<String> lines, File wrapperFolder) {
            return commandPath(wrapperFolder, InstanceCfg.isQt(lines) ? "$" : "");
        }

        @Override
        Failure findProblem(File wrapperFolder) {
            try {
                return path(withFormatOfLauncher(readLines(file), instanceDir), wrapperFolder) == null ? Failure.dollarInPath(wrapperFolder) : null;
            } catch (IOException | RuntimeException e) {
                return Failure.of(e, file);
            }
        }

        @Override
        Result closeLauncher() {
            return closeLaunchers.get();
        }

        @Override
        Result install(File wrapperFolder) {
            try {
                // Read after closing: the launcher may flush settings on exit.
                Result closed = closeLaunchers.get();
                if (!closed.success) return closed;
                List<String> old = readLines(file);
                List<String> lines = withFormatOfLauncher(old, instanceDir);
                String path = path(lines, wrapperFolder);
                if (path == null) return Result.failed(Failure.dollarInPath(wrapperFolder));
                InstanceCfg.currentWrapper(lines).save(instanceDir);
                write(old, InstanceCfg.install(lines, readLauncherCfg(instanceDir), path, brand));
                return Result.SUCCESS;
            } catch (IOException | RuntimeException e) {
                return Result.failed(Failure.of(e, file));
            }
        }

        @Override
        Result uninstall() {
            try {
                Result closed = closeLaunchers.get();
                if (!closed.success) return closed;
                List<String> old = readLines(file);
                write(old, InstanceCfg.uninstall(withFormatOfLauncher(old, instanceDir), readLauncherCfg(instanceDir), brand,
                    ReplacedCommand.read(instanceDir)));
                ReplacedCommand.remove(instanceDir);
                return Result.SUCCESS;
            } catch (IOException | RuntimeException e) {
                return Result.failed(Failure.of(e, file));
            }
        }

        private void write(List<String> old, List<String> lines) throws IOException {
            if (!lines.equals(old)) ConfigFile.writeLines(file.toPath(), lines);
        }
    }

    private static final class AtLauncher extends WrapperSetup {
        private final File file;
        private final File instanceDir;
        /** instance.json from before an installation that turned the commands on. The EXE uses the same name. */
        private final File copy;
        private final String brand;
        private final Predicate<Boolean> close;

        AtLauncher(File file, String brand, Predicate<Boolean> close) {
            this.file = file;
            this.instanceDir = file.getAbsoluteFile().getParentFile();
            this.copy = new File(instanceDir, file.getName() + ".before-toolscreen");
            this.brand = brand;
            this.close = close;
        }

        private JsonObject readCopy() {
            try {
                return readJson(copy);
            } catch (IOException | RuntimeException e) {
                return null;
            }
        }

        @Override
        Failure findProblem(File wrapperFolder) {
            try {
                readJson(file);
                return path(wrapperFolder) == null ? Failure.spaceInPath(wrapperFolder) : null;
            } catch (IOException | RuntimeException e) {
                return Failure.of(e, file);
            }
        }

        private static String path(File wrapperFolder) {
            return commandPath(wrapperFolder, " \t");
        }

        @Override
        Result install(File wrapperFolder) {
            return change(wrapperFolder);
        }

        @Override
        Result uninstall() {
            return change(null);
        }

        /** Null uninstalls. */
        private Result change(File wrapperFolder) {
            try {
                readJson(file);
                if (!close.test(wrapperFolder != null)) return Result.CANCELLED;
                // Closing a launcher may flush its settings. Preserve those final changes.
                Failure problem = wrapperFolder != null ? findProblem(wrapperFolder) : null;
                if (problem != null) return Result.failed(problem);
                JsonObject root = readJson(file);
                JsonObject launcher = readLauncherJson(instanceDir);
                if (wrapperFolder != null) {
                    ReplacedCommand current = InstanceJson.currentWrapper(root, launcher);
                    if (InstanceJson.needsCopy(root, launcher, copy.isFile())) {
                        ConfigFile.write(copy.toPath(), Files.readAllBytes(file.toPath()));
                    } else if (!current.isOurs() && InstanceJson.hasActiveCommands(root, launcher)) {
                        //noinspection ResultOfMethodCallIgnored
                        copy.delete(); // The player has changed the commands since.
                    }
                    current.save(instanceDir);
                    ConfigFile.write(file.toPath(), InstanceJson.install(root, launcher, path(wrapperFolder), brand));
                } else {
                    ConfigFile.write(file.toPath(), InstanceJson.uninstall(root, launcher, readCopy(), brand, ReplacedCommand.read(instanceDir)));
                    ReplacedCommand.remove(instanceDir);
                    //noinspection ResultOfMethodCallIgnored
                    copy.delete();
                }
                return Result.SUCCESS;
            } catch (IOException | RuntimeException e) {
                return Result.failed(Failure.of(e, file));
            }
        }
    }
}
