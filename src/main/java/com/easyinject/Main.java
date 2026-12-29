package com.easyinject;

import com.easyinject.InstallerDialog.Answer;
import com.easyinject.InstallerWindows.Failure;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.Shell32;
import com.sun.jna.platform.win32.Shell32Util;
import com.sun.jna.platform.win32.ShellAPI;
import com.sun.jna.platform.win32.WinBase;
import com.sun.jna.platform.win32.WinDef;
import com.sun.jna.platform.win32.WinNT;
import com.sun.jna.ptr.IntByReference;

import java.io.ByteArrayOutputStream;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.net.URISyntaxException;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;

/**
 * EasyInjectBundled - Java DLL Injector with Embedded DLLs
 * 
 * This version embeds all DLLs inside the JAR at build time.
 * At runtime, it extracts them to %USERPROFILE%/.config/<brand>/dlls and injects them.
 * The <brand> folder name is derived from branding.properties (brand.name).
 * 
 * Two-phase execution model:
 * - Launcher Mode (default): Spawns watcher process and exits immediately with code 0
 * - Watcher Mode (--watcher): Polls for the Minecraft JVM and injects DLLs as
 *   soon as it is identified, before native graphics initialization can race
 *   ahead of the injector.
 * - Info Mode (--info): Prints information about embedded DLLs
 */
public class Main {

    // Branding - loaded from branding.properties
    private static String PROJECT_NAME = "EasyInjectBundled";
    private static String VERSION = "1.0";
    
    private static final String WATCHER_ARG = "--watcher";
    private static final String LAUNCHER_ARG = "--launcher";
    private static final String STARTED_ARG = "--started";
    private static final String INFO_ARG = "--info";
    private static final String PRELAUNCH_ARG = "--prelaunch";
    private static final String DEFENDER_ELEVATED_ENSURE_ARG = "--defender-elevated-ensure";
    // <compatibility-policy>
    private static final String DEFENDER_ELEVATED_SELFJAR_ARG = "--defender-elevated-selfjar";
    // </compatibility-policy>
    private static final String DEFENDER_ELEVATED_OUT_ARG = "--defender-elevated-out";
    private static final String DLL_RESOURCE_PATH = "dlls/";
    private static final String PAYLOAD_ARCH = payloadArchitectureFor(System.getProperty("os.arch", ""));
    private static final String LOGGER_DLL_NAME = "liblogger_" + PAYLOAD_ARCH + ".dll";
    private static final String LOG_FILE = "injector.log";
    private static final int POLL_INTERVAL_MS = 100;
    private static final int LONG_WAIT_POLL_INTERVAL_MS = 500;
    private static final int TIMEOUT_SECONDS = 120;
    // Prism and MultiMC run the pre-launch command before they download the game's files.
    private static final int LAUNCHER_TIMEOUT_SECONDS = 30 * 60;
    // Some mods for old versions restart the game in a newer Java. The new JVM can start after the first has ended.
    private static final int RESTART_WAIT_SECONDS = 60;
    private static final int RESTART_WAIT_AFTER_EXIT_SECONDS = 5;

    static String payloadArchitectureFor(String architecture) {
        String arch = architecture == null ? "" : architecture.toLowerCase(java.util.Locale.ROOT);
        return (arch.equals("aarch64") || arch.equals("arm64")) ? "arm64" : "x64";
    }

    static boolean isPayloadForArchitecture(String fileName, String architecture) {
        String lower = fileName.toLowerCase(java.util.Locale.ROOT);
        String payloadArch = payloadArchitectureFor(architecture);
        if (lower.equals("liblogger_x64.dll") || lower.equals("toolscreen_x64.dll")) {
            return payloadArch.equals("x64");
        }
        if (lower.equals("liblogger_arm64.dll") || lower.equals("toolscreen_arm64.dll")) {
            return payloadArch.equals("arm64");
        }
        return true;
    }

    static String installedPayloadName(String packagedName) {
        String lower = packagedName.toLowerCase(java.util.Locale.ROOT);
        if (lower.equals("toolscreen_x64.dll") || lower.equals("toolscreen_arm64.dll")) {
            return "Toolscreen.dll";
        }
        return packagedName;
    }
    
    private static PrintWriter logWriter = null;
    private static SimpleDateFormat dateFormat = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");
    private static final List<List<String>> savedLauncherCommandsForRestart = new ArrayList<List<String>>();

    static {
        // Load branding from embedded properties file
        loadBranding();
    }

    private static void loadBranding() {
        try {
            InputStream is = Main.class.getResourceAsStream("/branding.properties");
            if (is != null) {
                Properties props = new Properties();
                props.load(is);
                is.close();
                
                String name = props.getProperty("brand.name");
                if (name != null && !name.isEmpty()) {
                    PROJECT_NAME = name;
                }
                
                String ver = props.getProperty("brand.version");
                if (ver != null && !ver.isEmpty()) {
                    VERSION = ver;
                }
            }
        } catch (Exception e) {
            // Use defaults if loading fails
        }
    }

    private static InstallerWindows windows() {
        return new InstallerWindows(PROJECT_NAME, VERSION);
    }

    public static void main(String[] args) {
        if (MacInstaller.isMac()) {
            System.exit(runOnMac(args));
            return;
        }
        OsCheck.requireWindowsOrExit(windows());
        chooseJnaFolder();

        // Internal elevated helper mode (used to ensure Defender exclusions with a single UAC prompt).
        if (hasArgument(args, DEFENDER_ELEVATED_ENSURE_ARG)) {
            System.exit(runDefenderElevatedEnsureMode(args));
            return;
        }

        if (hasArgument(args, INFO_ARG)) {
            System.exit(runInfoMode());
        } else if (hasArgument(args, WATCHER_ARG)) {
            System.exit(runWatcherMode(ProcessUtils.ProcessIdentity.parse(getArgumentValue(args, LAUNCHER_ARG)),
                parseLaunchTime(getArgumentValue(args, STARTED_ARG))));
        } else {
            // Check if running from pre-launch (has --prelaunch flag or INST_ID env var) or double-clicked
            String instId = System.getenv("INST_ID");
            if (hasArgument(args, PRELAUNCH_ARG) || (instId != null && !instId.isEmpty())) {
                System.exit(runLauncherMode());
            } else {
                System.exit(showDoubleClickWarning());
            }
        }
    }

    private static int runOnMac(String[] args) {
        String instId = System.getenv("INST_ID");
        if (hasArgument(args, PRELAUNCH_ARG) || (instId != null && !instId.isEmpty())) {
            // An instance from Windows still has this command. The game must start.
            System.out.println("[" + PROJECT_NAME + "] This pre-launch command does nothing on macOS. To install "
                + PROJECT_NAME + " for this instance, double-click the JAR in its folder.");
            return 0;
        }
        try {
            return MacInstaller.run(new File(getJarPath()).getParentFile());
        } catch (Exception e) {
            showFailedWindow(Failure.other(InstallerWindows.reason(e)));
            return 1;
        }
    }

    /** Returns 0 if there is nothing usable. */
    static long parseLaunchTime(String text) {
        try {
            return Math.max(0, Long.parseLong(text));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    /** Java passes paths in the ANSI code page to java.exe's command line and to LoadLibrary. */
    static boolean isAnsi(String path) {
        try {
            return Charset.forName(System.getProperty("sun.jnu.encoding")).newEncoder().canEncode(path);
        } catch (RuntimeException e) {
            return true;
        }
    }

    /**
     * JNA loads its DLL from the TEMP folder. If that path is not ANSI, use a folder of our own instead. It must
     * be one that other users of the PC cannot write to, so not ProgramData.
     */
    static void chooseJnaFolder() {
        if (System.getProperty("jna.tmpdir") != null || isAnsi(System.getProperty("java.io.tmpdir", ""))) {
            return;
        }
        List<File> folders = new ArrayList<File>();
        folders.add(new File(getPreferredPersistentDllDir().getParentFile(), "jna"));
        String jarPath = safeGetJarPathOrNull();
        if (jarPath != null) {
            folders.add(new File(new File(jarPath).getParentFile(), "jna"));
        }
        for (File folder : folders) {
            if (isAnsi(folder.getAbsolutePath()) && (folder.isDirectory() || folder.mkdirs())) {
                System.setProperty("jna.tmpdir", folder.getAbsolutePath());
                return;
            }
        }
    }

    /** The JAR for a java command that runs in workingDir: a relative path if java.exe cannot read the full one. */
    static String jarArgument(String jarPath, String workingDir) {
        if (!isAnsi(jarPath)) {
            try {
                String relative = new File(workingDir).getAbsoluteFile().toPath().relativize(new File(jarPath).toPath()).toString();
                if (isAnsi(relative)) {
                    return relative;
                }
            } catch (IllegalArgumentException e) {
                // They are on different drives.
            }
        }
        return jarPath;
    }

    /**
     * Prism and MultiMC run the command in the game folder, which is directly inside the instance folder. A path
     * from there keeps working when the instance folder gets a name that java.exe cannot read.
     */
    static String preLaunchCommandCfg(String jarRelativePath) {
        return "\\\"$INST_JAVA\\\" -jar \\\"../" + jarRelativePath + "\\\"";
    }

    /**
     * Handle double-click: look for instance.cfg (MultiMC/Prism) or instance.json (ATLauncher)
     * and install PreLaunchCommand.
     */
    private static int showDoubleClickWarning() {
        if (isMcsrLauncherInstance(resolveInstanceDirFromJar())) {
            windows().mcsrLauncher().show();
            return 1;
        }

        // Get the actual JAR file and its directory. We must be able to create a stable jar copy.
        File jarFile = null;
        try {
            File file = new File(getJarPath());
            if (file.isFile()) {
                jarFile = file;
            }
        } catch (Exception e) {
            // Reported below
        }
        File jarDir = jarFile != null ? jarFile.getParentFile() : null;
        if (jarDir == null) {
            showFailedWindow(Failure.other("The path of this JAR file was not found."));
            return 1;
        }

        // For launcher integration, always install/run via a stable filename:
        // <brand>.jar in the same folder as the current jar.
        // This keeps the MultiMC/Prism PreLaunchCommand stable across updates.
        File stableJar = new File(jarDir, getStableSelfJarFileName());
        boolean isStableJar = stableJar.getAbsolutePath().equalsIgnoreCase(jarFile.getAbsolutePath());
        String jarFilename = isStableJar ? jarFile.getName() : stableJar.getName();

        File instanceDir = instanceRootFor(jarDir);
        ModrinthDetection modrinthDetection = detectModrinthInstance(jarDir);

        // Outside an instance there is nothing to install. A JAR copied here earlier is still replaced, because
        // the user may have set up its launcher by hand.
        if (modrinthDetection.instance != null || hasSupportedConfig(instanceDir) || (!isStableJar && stableJar.isFile())) {
            // If the user double-clicks the JAR, start with a clean log for easier troubleshooting.
            resetLogFilesForStartup();
            takeWatcherTurn();

            if (!isStableJar) {
                try {
                    copyWithRetry(jarFile.toPath(), stableJar.toPath());
                } catch (Throwable copyErr) {
                    // If we can't create the stable jar, don't install a broken prelaunch command.
                    showFailedWindow(Failure.of(copyErr, stableJar));
                    return 1;
                }
            }

            // Prepare persistent DLL directory + Defender exclusion (may trigger UAC)
            // This must be based on the stable launcher jar (e.g. Toolscreen.jar).
            prepareDllFolderAndDefenderExclusionForInstall(stableJar);
        }

        String jarRelativePath = (instanceDir.equals(jarDir) ? "" : jarDir.getName() + "/") + jarFilename;
        String prelaunchCommandAtLauncher = "\"$INST_JAVA\" -jar \"$INST_DIR/" + jarRelativePath + "\"";

        if (modrinthDetection.error != null) {
            // Same as the native installer: a database we could not read means we cannot tell whether this
            // is a Modrinth instance, so report the error instead of falling through to "no instance found".
            showFailedWindow(Failure.modrinth(modrinthDetection.error));
            return 1;
        }
        ModrinthInstance modrinth = modrinthDetection.instance;
        if (modrinth != null) {
            InstallResult result = installForModrinthProfile(stableJar, jarRelativePath, modrinth);
            return finishInstall(result, instanceDir, jarDir, () -> clearModrinthPreLaunchHook(modrinth));
        }

        File instanceCfg = new File(instanceDir, "instance.cfg");
        File instanceJson = new File(instanceDir, "instance.json");

        if (instanceCfg.isFile()) {
            InstallResult result = installPreLaunchCommand(instanceCfg, preLaunchCommandCfg(jarRelativePath));
            return finishInstall(result, instanceDir, jarDir, () -> installPreLaunchCommand(instanceCfg, ""));
        } else if (hasSupportedConfig(instanceDir)) {
            InstallResult result = installPreLaunchCommandJson(instanceJson, prelaunchCommandAtLauncher + " " + PRELAUNCH_ARG);
            return finishInstall(result, instanceDir, jarDir, () -> installPreLaunchCommandJson(instanceJson, ""));
        } else {
            // Of the launchers with an instance.json, only GDLauncher is turned away.
            (instanceJson.isFile() ? windows().gdLauncher() : windows().setup()).show();
            return 1;
        }
    }

    /** Returns the exit code. */
    private static int finishInstall(InstallResult result, File instanceDir, File jarDir,
                                     java.util.function.Supplier<InstallResult> uninstaller) {
        if (!result.success) {
            if (result.failure != null) {
                showFailedWindow(result.failure);
            }
            return 1;
        }
        ensurePrelaunchTxtExists(instanceDir, jarDir);

        InstallerWindows windows = windows();
        while (windows.installed(instanceDir).show() == Answer.UNINSTALL) {
            if (windows.uninstallQuestion(instanceDir).show() != Answer.UNINSTALL) {
                continue;
            }
            InstallResult uninstalled = uninstaller.get();
            if (uninstalled.success) {
                windows.uninstalled(instanceDir).show();
                break;
            }
            if (uninstalled.failure != null) {
                windows.uninstallFailed(uninstalled.failure).show();
            }
        }
        restartSavedLaunchersAfterConfirmation();
        return 0;
    }

    private static void showFailedWindow(Failure failure) {
        windows().failed(failure).show();
        restartSavedLaunchersAfterConfirmation();
    }

    private static class ModrinthInstance {
        final String profilePath;
        final File dbFile;
        ModrinthInstance(String profilePath, File dbFile) {
            this.profilePath = profilePath;
            this.dbFile = dbFile;
        }
    }

    /** The detected instance, or the last database error when no candidate database held the profile. */
    private static class ModrinthDetection {
        final ModrinthInstance instance;
        final String error;
        ModrinthDetection(ModrinthInstance instance, String error) {
            this.instance = instance;
            this.error = error;
        }
    }

    /**
     * The current Modrinth database stores launch overrides as JSON, keyed by
     * instance id. Keep the parsed object so changing the pre-launch hook does
     * not discard the user's other per-instance launch settings.
     */
    private static class ModrinthHook {
        final boolean currentSchema;
        final String instanceId;
        final JsonObject overrides;

        ModrinthHook(boolean currentSchema, String instanceId, JsonObject overrides) {
            this.currentSchema = currentSchema;
            this.instanceId = instanceId;
            this.overrides = overrides;
        }
    }

    @FunctionalInterface
    private interface ModrinthSqlOp {
        InstallResult run(java.sql.Connection conn) throws java.sql.SQLException;
    }

    private static ModrinthDetection detectModrinthInstance(File jarDir) {
        ModrinthDetection none = new ModrinthDetection(null, null);
        if (jarDir == null) return none;
        File dir = instanceRootFor(canonicalize(jarDir));

        File profilesDir = dir.getParentFile();
        if (profilesDir == null || !profilesDir.getName().equals("profiles")) return none;

        String profilePath = dir.getName();
        String error = null;
        for (File dbFile : findModrinthDatabaseCandidates(profilesDir)) {
            try {
                if (modrinthDatabaseContainsProfile(dbFile, profilePath)) {
                    return new ModrinthDetection(new ModrinthInstance(profilePath, dbFile), null);
                }
            } catch (Throwable t) {
                // UnsatisfiedLinkError from the SQLite natives is an Error, not an Exception.
                error = "Cannot read Modrinth database " + dbFile.getAbsolutePath() + ": " + describeThrowable(t);
                log("[" + PROJECT_NAME + "] " + error);
            }
        }
        return new ModrinthDetection(null, error);
    }

    /**
     * Modrinth normally keeps app.db alongside profiles, but its custom data
     * directory setting moves profiles without moving the settings database.
     * These candidates mirror Modrinth's current Windows settings directory.
     */
    private static List<File> findModrinthDatabaseCandidates(File profilesDir) {
        Map<String, File> candidates = new LinkedHashMap<String, File>();
        File configDir = profilesDir.getParentFile();
        addModrinthDatabaseCandidate(candidates, configDir == null ? null : new File(configDir, "app.db"));
        addModrinthDatabaseCandidate(candidates, databaseInDirectory(System.getenv("THESEUS_CONFIG_DIR")));
        for (String root : new String[] { System.getenv("APPDATA"), System.getenv("LOCALAPPDATA") }) {
            addModrinthDatabaseCandidate(candidates, databaseInDirectory(root, "com.modrinth.theseus"));
            addModrinthDatabaseCandidate(candidates, databaseInDirectory(root, "ModrinthApp"));
        }
        return new ArrayList<File>(candidates.values());
    }

    private static File databaseInDirectory(String parent, String child) {
        return parent == null || parent.trim().isEmpty() ? null : new File(new File(parent), child + File.separator + "app.db");
    }

    private static File databaseInDirectory(String directory) {
        return directory == null || directory.trim().isEmpty() ? null : new File(directory, "app.db");
    }

    private static void addModrinthDatabaseCandidate(Map<String, File> candidates, File dbFile) {
        if (dbFile == null || !dbFile.isFile()) return;
        File canonical = canonicalize(dbFile);
        candidates.put(canonical.getAbsolutePath().toLowerCase(), canonical);
    }

    private static boolean modrinthDatabaseContainsProfile(File dbFile, String profilePath) throws java.sql.SQLException {
        try (java.sql.Connection conn = openModrinthDb(dbFile, false)) {
            if (modrinthUsesCurrentSchema(conn)) {
                try (java.sql.PreparedStatement ps = conn.prepareStatement(
                        "SELECT 1 FROM instances WHERE path = ?")) {
                    ps.setString(1, profilePath);
                    try (java.sql.ResultSet rs = ps.executeQuery()) {
                        return rs.next();
                    }
                }
            }
            try (java.sql.PreparedStatement ps = conn.prepareStatement(
                    "SELECT 1 FROM profiles WHERE path = ?")) {
                ps.setString(1, profilePath);
                try (java.sql.ResultSet rs = ps.executeQuery()) {
                    return rs.next();
                }
            }
        }
    }

    private static String describeThrowable(Throwable t) {
        String message = t.getMessage();
        return message == null || message.trim().isEmpty() ? t.getClass().getName() : t.getClass().getSimpleName() + ": " + message;
    }

    private static File canonicalize(File f) {
        try { return f.getCanonicalFile(); }
        catch (Exception e) { return f.getAbsoluteFile(); }
    }

    private static boolean isMinecraftDir(File dir) {
        String n = dir.getName().toLowerCase();
        return n.equals("minecraft") || n.equals(".minecraft");
    }

    private static boolean isInstanceDir(File dir) {
        File parent = dir.getParentFile();
        return new File(dir, "instance.cfg").isFile() || new File(dir, "instance.json").isFile()
            || (parent != null && parent.getName().equals("profiles"));
    }

    private static boolean hasSupportedConfig(File dir) {
        File instanceJson = new File(dir, "instance.json");
        return new File(dir, "instance.cfg").isFile() || (instanceJson.isFile() && !InstanceJson.isGdLauncher(instanceJson));
    }

    /**
     * The instance that a folder belongs to. A folder named minecraft or .minecraft is the game folder inside
     * the instance, unless it is an instance with that name itself.
     */
    static File instanceRootFor(File dir) {
        File parent = dir.getParentFile();
        if (parent == null || !isMinecraftDir(dir)) return dir;
        return !isInstanceDir(parent) && isInstanceDir(dir) ? dir : parent;
    }

    // Where the app expands variables, $INST_JAVA is the Java this instance launches with, so the hook keeps
    // working when the installer's own Java is updated, removed or 32-bit. Other app versions get the
    // installer's javaw.exe, which avoids a console window.
    static String modrinthWrapperCommand(File stableJar, String jarRelativePath, boolean expandsHookVariables) {
        String java = expandsHookVariables ? "$INST_JAVA" : getJavawExePath();
        // Modrinth's app directory can be moved, so avoid an absolute path where the app allows it.
        String jar = expandsHookVariables ? "$INST_DIR/" + jarRelativePath : stableJar.getAbsolutePath();
        return "\"" + java + "\" -jar \"" + jar + "\" " + PRELAUNCH_ARG;
    }

    private static InstallResult installForModrinthProfile(File stableJar, String jarRelativePath, ModrinthInstance modrinth) {
        return withModrinthDb(modrinth, conn -> {
            ModrinthHook hook = readModrinthHook(conn, modrinth.profilePath);
            if (hook == null) return profileNotFound(modrinth.profilePath);
            return writeModrinthHook(conn, modrinth.profilePath, hook,
                modrinthWrapperCommand(stableJar, jarRelativePath, modrinthExpandsHookVariables(conn)));
        });
    }

    // Modrinth App 0.17.4 and later expand variables such as $INST_DIR in hooks. The database does not record
    // the app version, and 0.17.3 has the same migrations as 0.17.4, so look for a later migration.
    static boolean modrinthExpandsHookVariables(java.sql.Connection conn) {
        try (java.sql.Statement st = conn.createStatement();
             java.sql.ResultSet rs = st.executeQuery("SELECT 1 FROM _sqlx_migrations WHERE version >= 20260805120000")) {
            return rs.next();
        } catch (java.sql.SQLException e) {
            return false;
        }
    }

    private static InstallResult clearModrinthPreLaunchHook(ModrinthInstance modrinth) {
        return withModrinthDb(modrinth, conn -> {
            ModrinthHook hook = readModrinthHook(conn, modrinth.profilePath);
            return hook == null ? profileNotFound(modrinth.profilePath)
                : writeModrinthHook(conn, modrinth.profilePath, hook, null);
        });
    }

    private static InstallResult withModrinthDb(ModrinthInstance modrinth, ModrinthSqlOp op) {
        if (!modrinth.dbFile.exists()) {
            return InstallResult.failed(Failure.modrinth("Modrinth App database not found at: " + modrinth.dbFile.getAbsolutePath()));
        }
        try (java.sql.Connection conn = openModrinthDb(modrinth.dbFile, true)) {
            return op.run(conn);
        } catch (Throwable e) {
            return InstallResult.failed(Failure.modrinth("Modrinth database error: " + describeThrowable(e)));
        }
    }

    // Never create a database: a missing file means a wrong guess, not an empty Modrinth install.
    private static java.sql.Connection openModrinthDb(File dbFile, boolean writable) throws java.sql.SQLException {
        useSqliteTempDir();
        org.sqlite.SQLiteConfig config = new org.sqlite.SQLiteConfig();
        if (writable) {
            config.resetOpenMode(org.sqlite.SQLiteOpenMode.CREATE);
        } else {
            config.setReadOnly(true);
        }
        config.setBusyTimeout(30000);
        return config.createConnection("jdbc:sqlite:" + dbFile.getAbsolutePath());
    }

    // sqlite-jdbc extracts its native library into org.sqlite.tmpdir (java.io.tmpdir by default). Temp
    // cleaners and antivirus quarantine break that copy, so keep it in Toolscreen's own folder.
    private static void useSqliteTempDir() {
        if (System.getProperty("org.sqlite.tmpdir") != null) return;
        File dllDir = getPreferredPersistentDllDir();
        File base = dllDir.getParentFile() != null ? dllDir.getParentFile() : dllDir;
        File sqliteDir = new File(base, "sqlite");
        if (sqliteDir.isDirectory() || sqliteDir.mkdirs()) {
            System.setProperty("org.sqlite.tmpdir", sqliteDir.getAbsolutePath());
        }
    }

    private static boolean modrinthUsesCurrentSchema(java.sql.Connection conn) throws java.sql.SQLException {
        try (java.sql.PreparedStatement ps = conn.prepareStatement(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'instances'")) {
            try (java.sql.ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    /** Returns the hook record, or null when the profile/instance is absent. */
    private static ModrinthHook readModrinthHook(java.sql.Connection conn, String profilePath) throws java.sql.SQLException {
        if (modrinthUsesCurrentSchema(conn)) {
            try (java.sql.PreparedStatement ps = conn.prepareStatement(
                    // Modrinth stores this column as SQLite JSONB. json(...) converts
                    // the binary representation back to text before Gson parses it.
                    "SELECT instances.id, json(instance_launch_overrides.overrides) " +
                    "FROM instances LEFT JOIN instance_launch_overrides " +
                    "ON instance_launch_overrides.instance_id = instances.id WHERE instances.path = ?")) {
                ps.setString(1, profilePath);
                try (java.sql.ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) return null;
                    JsonObject overrides = parseModrinthOverrides(rs.getString(2));
                    return new ModrinthHook(true, rs.getString(1), overrides);
                }
            }
        }
        try (java.sql.PreparedStatement ps = conn.prepareStatement(
                "SELECT path FROM profiles WHERE path = ?")) {
            ps.setString(1, profilePath);
            try (java.sql.ResultSet rs = ps.executeQuery()) {
                return rs.next() ? new ModrinthHook(false, null, null) : null;
            }
        }
    }

    private static InstallResult writeModrinthHook(java.sql.Connection conn, String profilePath, ModrinthHook hook, String value) throws java.sql.SQLException {
        if (hook.currentSchema) {
            JsonObject hooks = getModrinthHooks(hook.overrides, value != null);
            if (value == null) {
                if (hooks != null) {
                    hooks.remove("pre_launch");
                    if (hooks.entrySet().isEmpty()) hook.overrides.remove("hooks");
                }
            } else {
                hooks.addProperty("pre_launch", value);
            }
            try (java.sql.PreparedStatement ps = conn.prepareStatement(
                    "INSERT INTO instance_launch_overrides (instance_id, overrides) VALUES (?, jsonb(?)) " +
                    "ON CONFLICT(instance_id) DO UPDATE SET overrides = excluded.overrides")) {
                ps.setString(1, hook.instanceId);
                ps.setString(2, hook.overrides.toString());
                ps.executeUpdate();
            }
            return InstallResult.SUCCESS;
        }
        try (java.sql.PreparedStatement ps = conn.prepareStatement(
                "UPDATE profiles SET override_hook_pre_launch = ? WHERE path = ?")) {
            ps.setString(1, value);
            ps.setString(2, profilePath);
            if (ps.executeUpdate() == 0) return profileNotFound(profilePath);
        }
        return InstallResult.SUCCESS;
    }

    private static JsonObject parseModrinthOverrides(String value) throws java.sql.SQLException {
        if (value == null || value.trim().isEmpty() || value.trim().equals("null")) return new JsonObject();
        try {
            JsonElement parsed = JsonParser.parseString(value);
            if (!parsed.isJsonObject()) throw new IllegalArgumentException("launch overrides are not a JSON object");
            return parsed.getAsJsonObject();
        } catch (Exception e) {
            throw new java.sql.SQLException("Invalid Modrinth launch overrides JSON", e);
        }
    }

    private static JsonObject getModrinthHooks(JsonObject overrides, boolean create) {
        JsonElement hooksElement = overrides.get("hooks");
        if (hooksElement != null && hooksElement.isJsonObject()) return hooksElement.getAsJsonObject();
        if (!create) return null;
        JsonObject hooks = new JsonObject();
        overrides.add("hooks", hooks);
        return hooks;
    }

    private static InstallResult profileNotFound(String profilePath) {
        return InstallResult.failed(Failure.modrinth("Modrinth instance '" + profilePath + "' not found in database."));
    }

    /**
     * Create an empty prelaunch.txt file in the instance root folder (best-effort).
     *
     * This is used as a user-editable prelaunch chain file. If the file already exists,
     * it is left untouched. An empty file would also replace one that findPrelaunchTxt still uses.
     */
    static void ensurePrelaunchTxtExists(File instanceDir, File jarDir) {
        if (instanceDir == null || !instanceDir.isDirectory()) {
            return;
        }

        try {
            File f = new File(instanceDir, "prelaunch.txt");
            if (f.exists() || findPrelaunchTxt(instanceDir, jarDir).isFile()) {
                return;
            }

            // Ensure parent exists and create empty file.
            File parent = f.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }

            //noinspection ResultOfMethodCallIgnored
            f.createNewFile();
        } catch (Throwable ignored) {
            // Best-effort; do not block installation.
        }
    }

    /**
     * Stable JAR filename used for launcher integration and self-updates.
     * Example: Toolscreen.jar
     */
    private static String getStableSelfJarFileName() {
        String base = PROJECT_NAME;
        if (base == null) {
            base = "Toolscreen";
        }
        base = base.trim();
        if (base.isEmpty()) {
            base = "Toolscreen";
        }

        // Sanitize for Windows filenames.
        base = base.replaceAll("[\\\\/:*\\\"<>|]", "_");
        return base + ".jar";
    }

    /**
     * On double-click install: ensure the persistent DLL folder exists, and ask to exclude it from Windows Defender.
     * The launcher integration can still be installed without the exclusion.
     */
    private static void prepareDllFolderAndDefenderExclusionForInstall(File installedJar) {
        File dllDir = getPreferredPersistentDllDir();
        if (!dllDir.isDirectory() && !dllDir.mkdirs()) {
            showFailedWindow(Failure.other("The folder " + dllDir.getAbsolutePath() + " could not be created."));
            System.exit(1);
            return;
        }

        String[] exclusions = defenderExclusions(dllDir, installedJar);
        if (areDefenderExclusionsPresent(exclusions)) {
            return;
        }

        InstallerWindows windows = windows();
        String folder = exclusions[0];
        String file = exclusions.length > 1 ? exclusions[1] : null;
        Answer answer = showDefenderWindow(windows.defender(folder, file));
        while (answer != Answer.SKIP) {
            if (answer == Answer.CANCEL) {
                System.exit(1);
                return;
            }

            // This shows one administrator prompt.
            String error = addDefenderExclusions(dllDir, installedJar);
            if (error == null || areDefenderExclusionsPresent(exclusions)) {
                return;
            }
            log("[" + PROJECT_NAME + "] The Windows Defender exclusions could not be added: " + error);

            answer = showDefenderWindow(windows.defenderManual(folder, file, Main::openWindowsSecurityExclusionsUi));
            if (answer == Answer.OK || answer == Answer.NO_WINDOW) {
                // Windows does not let every user read the exclusions.
                if (!areDefenderExclusionsPresent(exclusions)) {
                    windows.defenderUnknown().show();
                }
                return;
            }
        }
    }

    /** SKIP is only returned once the user has confirmed it. */
    private static Answer showDefenderWindow(InstallerDialog window) {
        while (true) {
            Answer answer = window.show();
            if (answer != Answer.SKIP || windows().defenderSkip().show() == Answer.OK) {
                return answer;
            }
        }
    }

    private static void openWindowsSecurityExclusionsUi() {
        // Best effort. Some Windows builds support windowsdefender: URI, others prefer ms-settings.
        try {
            new ProcessBuilder("cmd", "/C", "start", "", "windowsdefender:").start();
            return;
        } catch (Throwable ignored) {
            // ignore
        }
        try {
            new ProcessBuilder("cmd", "/C", "start", "", "ms-settings:windowsdefender").start();
        } catch (Throwable ignored) {
            // ignore
        }
    }

    // <compatibility-policy>
    /** The folder, then the JAR. */
    private static String[] defenderExclusions(File dllDir, File installedJar) {
        return new String[] {
            normalizePathForDefenderExclusionCheck(dllDir.getAbsolutePath()),
            normalizePathForDefenderExclusionCheck(installedJar.getAbsolutePath())
        };
    }

    private static boolean areDefenderExclusionsPresent(String[] exclusions) {
        for (String path : exclusions) {
            if (!isDefenderExclusionPresent("HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths", path)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Ensure the Defender exclusions using exactly one UAC prompt by spawning an elevated helper
     * instance of this JAR. The helper runs Get-MpPreference (admin) and adds what is missing.
     * Returns null, or why it did not work.
     */
    private static String addDefenderExclusions(File dllDir, File installedJar) {
        try {
            File outFile = File.createTempFile("easyinject-defender-ensure-", ".txt");
            outFile.deleteOnExit();

            String params =
                "-jar \"" + getJarPath() + "\" " +
                DEFENDER_ELEVATED_ENSURE_ARG + " \"" + dllDir.getAbsolutePath() + "\" " +
                DEFENDER_ELEVATED_SELFJAR_ARG + " \"" + installedJar.getAbsolutePath() + "\" " +
                DEFENDER_ELEVATED_OUT_ARG + " \"" + outFile.getAbsolutePath() + "\"";

            ExecResult elevated = execElevatedAndWait(getJavawExePath(), params, 120_000);
            String out = safeReadSmallTextFile(outFile);

            if (elevated.exitCode == 0) {
                return null;
            }

            String details = "Elevated ensure failed";
            if (elevated.output != null && !elevated.output.trim().isEmpty()) {
                details = elevated.output.trim();
            }
            if (out != null && !out.trim().isEmpty()) {
                details = details + ": " + out.trim();
            }
            return details;
        } catch (Throwable t) {
            return t.getClass().getName() + ": " + t.getMessage();
        }
    }

    // </compatibility-policy>
    // <reduced-policy>
//|    /** Reduced policy: exclude only the exact persistent DLL directory. */
//|    private static String[] defenderExclusions(File dllDir, File ignoredInstaller) {
//|        return new String[] { normalizeReducedDefenderPath(dllDir.getAbsolutePath()) };
//|    }
//|
//|    private static boolean areDefenderExclusionsPresent(String[] exclusions) {
//|        return isReducedDefenderExclusionPresent(exclusions[0]);
//|    }
//|
//|    /** Returns null, or why it did not work. */
//|    private static String addDefenderExclusions(File dllDir, File ignoredInstaller) {
//|        ReducedExecResult result = ensureReducedDefenderExclusionWithSingleUac(dllDir);
//|        return result.success ? null : result.output;
//|    }
//|
//|    private static ReducedExecResult ensureReducedDefenderExclusionWithSingleUac(File dllDir) {
//|        try {
//|            File outFile = File.createTempFile("easyinject-defender-", ".txt");
//|            if (!outFile.delete()) {
//|                return new ReducedExecResult(false, "Could not prepare helper result file");
//|            }
//|            String params = "-jar \"" + getJarPath() + "\" " + DEFENDER_ELEVATED_ENSURE_ARG
//|                + " \"" + dllDir.getCanonicalPath() + "\" " + DEFENDER_ELEVATED_OUT_ARG
//|                + " \"" + outFile.getAbsolutePath() + "\"";
//|            ReducedExecResult elevated = execReducedElevatedAndWait(getJavawExePath(), params, 120000);
//|            String details = readReducedResultFile(outFile);
//|            if (!outFile.delete()) outFile.deleteOnExit();
//|            if (elevated.success) return new ReducedExecResult(true, details);
//|            return new ReducedExecResult(false, details.isEmpty() ? elevated.output : details);
//|        } catch (Throwable t) {
//|            return new ReducedExecResult(false, t.getClass().getSimpleName() + ": " + t.getMessage());
//|        }
//|    }
//|
//|    private static String readReducedResultFile(File file) {
//|        if (file == null || !file.isFile()) return "";
//|        try {
//|            byte[] bytes = Files.readAllBytes(file.toPath());
//|            return new String(bytes, java.nio.charset.StandardCharsets.UTF_8).trim();
//|        } catch (Throwable ignored) {
//|            return "";
//|        }
//|    }
//|
//|    private static final class ReducedExecResult {
//|        final boolean success;
//|        final String output;
//|        ReducedExecResult(boolean success, String output) {
//|            this.success = success;
//|            this.output = output != null ? output : "";
//|        }
//|    }
//|    // </reduced-policy>

    private static String getJavawExePath() {
        try {
            String javaHome = System.getProperty("java.home");
            if (javaHome != null) {
                javaHome = javaHome.trim();
                if (!javaHome.isEmpty()) {
                    File f = new File(new File(javaHome, "bin"), "javaw.exe");
                    if (f.isFile()) {
                        return f.getAbsolutePath();
                    }
                    // Some JRE layouts require going up one level.
                    File parent = new File(javaHome).getParentFile();
                    if (parent != null) {
                        File f2 = new File(new File(parent, "bin"), "javaw.exe");
                        if (f2.isFile()) {
                            return f2.getAbsolutePath();
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
            // ignore
        }
        return "javaw.exe";
    }

    private static String getJavaExePath() {
        try {
            String javaHome = System.getProperty("java.home");
            if (javaHome != null) {
                javaHome = javaHome.trim();
                if (!javaHome.isEmpty()) {
                    File f = new File(new File(javaHome, "bin"), "java.exe");
                    if (f.isFile()) {
                        return f.getAbsolutePath();
                    }
                    // Some JRE layouts require going up one level.
                    File parent = new File(javaHome).getParentFile();
                    if (parent != null) {
                        File f2 = new File(new File(parent, "bin"), "java.exe");
                        if (f2.isFile()) {
                            return f2.getAbsolutePath();
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
            // ignore
        }
        return "java.exe";
    }

    /**
     * Resolve the Java executable to use when spawning child processes.
     *
     * Goal: use the same Java installation (and likely the same java/javaw flavor) as the current process.
     *
     * On Windows:
     * - If this process has a console, prefer java.exe.
     * - Otherwise prefer javaw.exe (common when double-clicking a JAR).
     */
    private static String getCurrentJavaExecutablePath() {
        try {
            if (isWindows()) {
                boolean hasConsole;
                try {
                    hasConsole = (System.console() != null);
                } catch (Throwable ignored) {
                    hasConsole = false;
                }
                return hasConsole ? getJavaExePath() : getJavawExePath();
            }

            // Non-Windows: use java from the current java.home when possible.
            String javaHome = System.getProperty("java.home");
            if (javaHome != null) {
                javaHome = javaHome.trim();
                if (!javaHome.isEmpty()) {
                    File f = new File(new File(javaHome, "bin"), "java");
                    if (f.isFile()) {
                        return f.getAbsolutePath();
                    }
                    File parent = new File(javaHome).getParentFile();
                    if (parent != null) {
                        File f2 = new File(new File(parent, "bin"), "java");
                        if (f2.isFile()) {
                            return f2.getAbsolutePath();
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
            // ignore
        }

        return isWindows() ? "javaw.exe" : "java";
    }

    /**
     * Elevated helper entry point. Must be executed with admin privileges.
     */
    // <compatibility-policy>
    private static int runDefenderElevatedEnsureMode(String[] args) {
        String target = getArgumentValue(args, DEFENDER_ELEVATED_ENSURE_ARG);
        String selfJarOverride = getArgumentValue(args, DEFENDER_ELEVATED_SELFJAR_ARG);
        String outPath = getArgumentValue(args, DEFENDER_ELEVATED_OUT_ARG);
        if (target == null || target.trim().isEmpty() || outPath == null || outPath.trim().isEmpty()) {
            return 2;
        }

        File outFile = new File(outPath);
        String psExe = getPowerShellExePath();
        if (psExe == null || psExe.trim().isEmpty()) {
            safeWriteTextFile(outFile, "PowerShell not available");
            return 3;
        }

        File script = null;
        try {
            script = File.createTempFile("easyinject-defender-ensure-", ".ps1");
            script.deleteOnExit();

            String selfJarPath = null;
            if (selfJarOverride != null && !selfJarOverride.trim().isEmpty()) {
                selfJarPath = selfJarOverride.trim();
            } else {
                selfJarPath = safeGetJarPathOrNull();
            }
            if (selfJarPath == null) {
                selfJarPath = "";
            }

            String scriptText =
                "param([string]$TargetPath, [string]$SelfJarPath, [string]$OutFile)\n" +
                "$ErrorActionPreference='Stop'\n" +
                DEFENDER_PATH_FUNCTIONS +
                "function IsCoveredByPref([string]$want) {\n" +
                "  try {\n" +
                "    $pref = Get-MpPreference\n" +
                "    if ($pref -ne $null -and $pref.ExclusionPath -ne $null) {\n" +
                "      foreach ($ex in $pref.ExclusionPath) { if (Covered $ex $want) { return $true } }\n" +
                "    }\n" +
                "  } catch { }\n" +
                "  return $false\n" +
                "}\n" +
                "function IsCoveredByReg([string]$want) {\n" +
                "  try {\n" +
                "    $regPath2 = 'HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths'\n" +
                "    $props = (Get-ItemProperty -Path $regPath2 -ErrorAction Stop).PSObject.Properties\n" +
                "    foreach ($pr in $props) {\n" +
                "      if ($pr.Name -in 'PSPath','PSParentPath','PSChildName','PSDrive','PSProvider') { continue }\n" +
                "      if (Covered $pr.Name $want) { return $true }\n" +
                "    }\n" +
                "  } catch { }\n" +
                "  return $false\n" +
                "}\n" +
                "try {\n" +
                "  if (-not (Test-Path -LiteralPath $TargetPath)) { New-Item -ItemType Directory -Force -Path $TargetPath | Out-Null }\n" +
                "  $targets = @()\n" +
                "  $targets += $TargetPath\n" +
                "  if (-not [string]::IsNullOrWhiteSpace($SelfJarPath)) {\n" +
                "    try { if (Test-Path -LiteralPath $SelfJarPath) { $targets += $SelfJarPath } } catch { }\n" +
                "  }\n" +
                "  $wants = @()\n" +
                "  foreach ($t in $targets) {\n" +
                "    $n = Normalize $t\n" +
                "    if (-not [string]::IsNullOrWhiteSpace($n)) { $wants += $n }\n" +
                "  }\n" +
                "  foreach ($t in $targets) {\n" +
                "    $want = Normalize $t\n" +
                "    if ([string]::IsNullOrWhiteSpace($want)) { continue }\n" +
                "    $covered = IsCoveredByPref $want\n" +
                "    if (-not $covered) {\n" +
                "      try { Add-MpPreference -ExclusionPath $t | Out-Null } catch { }\n" +
                "      try {\n" +
                "        $regPath = 'HKLM:\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths'\n" +
                "        if (-not (Test-Path -LiteralPath $regPath)) { New-Item -Path $regPath -Force | Out-Null }\n" +
                "        New-ItemProperty -Path $regPath -Name $want -PropertyType DWord -Value 0 -Force | Out-Null\n" +
                "      } catch { }\n" +
                "    }\n" +
                "  }\n" +
                "  # Verify with retries (Defender can update asynchronously).\n" +
                "  $ok = $false\n" +
                "  for ($i = 0; $i -lt 20 -and -not $ok; $i++) {\n" +
                "    $all = $true\n" +
                "    foreach ($w in $wants) {\n" +
                "      if ([string]::IsNullOrWhiteSpace($w)) { continue }\n" +
                "      $oneOk = (IsCoveredByPref $w)\n" +
                "      if (-not $oneOk) { $oneOk = (IsCoveredByReg $w) }\n" +
                "      if (-not $oneOk) { $all = $false; break }\n" +
                "    }\n" +
                "    if ($all) { $ok = $true; break }\n" +
                "    Start-Sleep -Milliseconds 250\n" +
                "  }\n" +
                "  if ($ok) { 'OK' | Out-File -FilePath $OutFile -Encoding UTF8 -Force; exit 0 }\n" +
                "  'FAIL: exclusion not detected after add' | Out-File -FilePath $OutFile -Encoding UTF8 -Force; exit 1\n" +
                "} catch {\n" +
                "  ('FAIL: ' + $_.Exception.Message) | Out-File -FilePath $OutFile -Encoding UTF8 -Force\n" +
                "  exit 1\n" +
                "}\n";

            FileWriter fw = new FileWriter(script);
            try {
                fw.write(scriptText);
            } finally {
                try { fw.close(); } catch (Throwable ignored) {}
            }

            ExecResult r = execCommandCapture(new String[] {
                psExe,
                "-NoProfile",
                "-WindowStyle", "Hidden",
                "-ExecutionPolicy", "Bypass",
                "-File", script.getAbsolutePath(),
                "-TargetPath", target,
                "-SelfJarPath", selfJarPath,
                "-OutFile", outFile.getAbsolutePath()
            });

            if (r.exitCode == 0) {
                return 0;
            }

            // Ensure some details exist for the parent process.
            String out = safeReadSmallTextFile(outFile);
            if (out == null || out.trim().isEmpty()) {
                safeWriteTextFile(outFile, r.output != null ? r.output : "FAIL");
            }
            return 1;
        } catch (Throwable t) {
            safeWriteTextFile(outFile, "FAIL: " + t.getClass().getName() + ": " + t.getMessage());
            return 1;
        }
    }

    /** Compares paths the way Defender applies folder exclusions: an excluded folder covers what is in it. */
    static final String DEFENDER_PATH_FUNCTIONS =
        "function Normalize([string]$p) {\n" +
        "  if ($p -eq $null) { return '' }\n" +
        "  $s = ($p.ToString()).Trim()\n" +
        "  if ($s.Length -gt 0 -and [int]$s[0] -eq 0xFEFF) { $s = $s.Substring(1).Trim() }\n" +
        "  $s = $s -replace '/', '\\\\'\n" +
        "  if ($s.StartsWith('\\\\?\\UNC\\')) { $s = '\\\\' + $s.Substring(8) }\n" +
        "  elseif ($s.StartsWith('\\\\?\\')) { $s = $s.Substring(4) }\n" +
        "  try { $s = [System.IO.Path]::GetFullPath($s) } catch {}\n" +
        "  while ($s.EndsWith('\\') -and $s.Length -gt 3) {\n" +
        "    if ($s.Length -eq 3 -and $s[1] -eq ':' -and $s[2] -eq '\\') { break }\n" +
        "    $s = $s.Substring(0, $s.Length-1)\n" +
        "  }\n" +
        "  if ($s.EndsWith('\\*')) { $s = $s.Substring(0, $s.Length-2) }\n" +
        "  return $s\n" +
        "}\n" +
        "function Covered([string]$ex, [string]$want) {\n" +
        "  $e = (Normalize $ex)\n" +
        "  $w = (Normalize $want)\n" +
        "  if ([string]::IsNullOrWhiteSpace($e) -or [string]::IsNullOrWhiteSpace($w)) { return $false }\n" +
        "  if ($e.Equals($w, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }\n" +
        "  if (-not $e.EndsWith('\\')) { $e = $e + '\\' }\n" +
        "  if (-not $w.EndsWith('\\')) { $w = $w + '\\' }\n" +
        "  return $w.StartsWith($e, [System.StringComparison]::OrdinalIgnoreCase)\n" +
        "}\n";

    private static void safeWriteTextFile(File f, String text) {
        if (f == null) {
            return;
        }
        try {
            OutputStream out = new FileOutputStream(f);
            try {
                byte[] b = (text != null ? text : "").getBytes("UTF-8");
                out.write(b);
            } finally {
                try { out.close(); } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {
            // ignore
        }
    }

    private static class AdminMpPreferenceCheckResult {
        final boolean checked;
        final boolean excluded;
        final String details;

        AdminMpPreferenceCheckResult(boolean checked, boolean excluded, String details) {
            this.checked = checked;
            this.excluded = excluded;
            this.details = details;
        }
    }

    /**
     * Run a ONE-TIME elevated (UAC) check that reads Defender exclusions via:
     * `Get-MpPreference | Select-Object -ExpandProperty ExclusionPath`
     *
     * We cannot capture stdout from an elevated ShellExecuteEx call, so we write results to a temp file.
     */
    private static AdminMpPreferenceCheckResult checkDefenderExclusionViaMpPreferenceAdminOnce(String path) {
        if (!isWindows()) {
            return new AdminMpPreferenceCheckResult(false, false, "Not Windows");
        }

        String wanted = normalizePathForDefenderExclusionCheck(path);
        if (wanted.isEmpty()) {
            return new AdminMpPreferenceCheckResult(false, false, "Empty path");
        }

        String psExe = getPowerShellExePath();
        if (psExe == null || psExe.trim().isEmpty()) {
            return new AdminMpPreferenceCheckResult(false, false, "PowerShell not available");
        }

        File script = null;
        File outFile = null;
        try {
            script = File.createTempFile("easyinject-defender-check-", ".ps1");
            script.deleteOnExit();
            outFile = File.createTempFile("easyinject-defender-check-", ".txt");
            outFile.deleteOnExit();

            String scriptText =
                "param([string]$OutFile)\n" +
                "$ErrorActionPreference='Stop'\n" +
                "try {\n" +
                "  Get-MpPreference | Select-Object -ExpandProperty ExclusionPath | ForEach-Object { $_ } | Out-File -FilePath $OutFile -Encoding UTF8 -Force\n" +
                "  exit 0\n" +
                "} catch {\n" +
                "  ($_.Exception.Message) | Out-File -FilePath $OutFile -Encoding UTF8 -Force\n" +
                "  exit 1\n" +
                "}\n";

            FileWriter fw = new FileWriter(script);
            try {
                fw.write(scriptText);
            } finally {
                try { fw.close(); } catch (Throwable ignored) {}
            }

            // Always elevate per requirement: one UAC prompt on startup for this check.
            // Keep the PowerShell window hidden (UAC prompt still appears).
            String params = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"" + script.getAbsolutePath() + "\" -OutFile \"" + outFile.getAbsolutePath() + "\"";
            ExecResult elevated = execElevatedAndWait(psExe, params, 90_000);
            if (elevated.exitCode != 0) {
                String details = elevated.output != null && !elevated.output.trim().isEmpty() ? elevated.output.trim() : "Admin check failed or was cancelled";
                // Try to read any message written by the script.
                String fileMsg = safeReadSmallTextFile(outFile);
                if (fileMsg != null && !fileMsg.trim().isEmpty()) {
                    details = details + ": " + fileMsg.trim();
                }
                return new AdminMpPreferenceCheckResult(true, false, details);
            }

            String out = safeReadSmallTextFile(outFile);
            if (out == null) {
                return new AdminMpPreferenceCheckResult(true, false, "Admin check produced no output");
            }

            String[] lines = out.split("\\r?\\n");
            for (String line : lines) {
                if (line == null) {
                    continue;
                }
                String exclusion = normalizePathForDefenderExclusionCheck(line);
                if (exclusion.isEmpty()) {
                    continue;
                }
                if (isPathCoveredByExclusion(exclusion, wanted)) {
                    return new AdminMpPreferenceCheckResult(true, true, null);
                }
            }

            return new AdminMpPreferenceCheckResult(true, false, null);
        } catch (Throwable t) {
            return new AdminMpPreferenceCheckResult(false, false, t.getClass().getName() + ": " + t.getMessage());
        }
    }

    private static String safeReadSmallTextFile(File f) {
        if (f == null) {
            return null;
        }
        try {
            if (!f.exists() || !f.isFile()) {
                return null;
            }
        } catch (Throwable ignored) {
            return null;
        }

        InputStream in = null;
        try {
            in = new java.io.FileInputStream(f);
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int total = 0;
            int n;
            while ((n = in.read(buf)) >= 0) {
                baos.write(buf, 0, n);
                total += n;
                if (total > 256 * 1024) {
                    break; // safety cap
                }
            }
            return new String(baos.toByteArray(), "UTF-8");
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
    }

    // </compatibility-policy>
    // <reduced-policy>
//|    private static int runDefenderElevatedEnsureMode(String[] args) {
//|        String requested = getReducedArgumentValue(args, DEFENDER_ELEVATED_ENSURE_ARG);
//|        String outPath = getReducedArgumentValue(args, DEFENDER_ELEVATED_OUT_ARG);
//|        if (requested == null || outPath == null) return 2;
//|
//|        File outFile = new File(outPath);
//|        boolean validatedOutFile = false;
//|        try {
//|            File tempDir = new File(System.getProperty("java.io.tmpdir")).getCanonicalFile();
//|            File canonicalOut = outFile.getCanonicalFile();
//|            String outName = canonicalOut.getName();
//|            if (!tempDir.equals(canonicalOut.getParentFile()) || !outName.startsWith("easyinject-defender-") || !outName.endsWith(".txt")) {
//|                return 2;
//|            }
//|            outFile = canonicalOut;
//|            validatedOutFile = true;
//|            String expected = getPreferredPersistentDllDir().getCanonicalPath();
//|            String actual = new File(requested).getCanonicalPath();
//|            if (!expected.equalsIgnoreCase(actual)) {
//|                writeReducedResult(outFile, "FAIL: requested path is not the configured persistent DLL directory");
//|                return 2;
//|            }
//|            if (isReducedDefenderExclusionPresent(actual)) {
//|                writeReducedResult(outFile, "OK: exclusion already present");
//|                return 0;
//|            }
//|
//|            String quoted = quotePowerShellLiteral(actual);
//|            String command = "$ErrorActionPreference='Stop'; $p='" + quoted + "'; "
//|                + "Add-MpPreference -ExclusionPath $p; "
//|                + "$ok=$false; for($i=0;$i -lt 20;$i++){ "
//|                + "foreach($e in (Get-MpPreference).ExclusionPath){ "
//|                + "if([IO.Path]::GetFullPath($e).TrimEnd('\\') -ieq [IO.Path]::GetFullPath($p).TrimEnd('\\')){$ok=$true;break} }; "
//|                + "if($ok){break}; Start-Sleep -Milliseconds 250 }; if(-not $ok){throw 'exclusion was not reported after Add-MpPreference'}";
//|            ReducedExecResult result = execReducedCommand(new String[] {
//|                getPowerShellExePathReduced(), "-NoProfile", "-NonInteractive", "-Command", command
//|            });
//|            if (!result.success) {
//|                writeReducedResult(outFile, "FAIL: " + result.output);
//|                return 1;
//|            }
//|            if (!isReducedDefenderExclusionPresent(actual)) {
//|                writeReducedResult(outFile, "FAIL: exclusion verification failed");
//|                return 1;
//|            }
//|            writeReducedResult(outFile, "OK");
//|            return 0;
//|        } catch (Throwable t) {
//|            if (validatedOutFile) writeReducedResult(outFile, "FAIL: " + t.getClass().getSimpleName() + ": " + t.getMessage());
//|            return 1;
//|        }
//|    }
//|
//|    private static String getReducedArgumentValue(String[] args, String name) {
//|        if (args == null) return null;
//|        for (int i = 0; i + 1 < args.length; i++) {
//|            if (name.equalsIgnoreCase(args[i])) return args[i + 1];
//|        }
//|        return null;
//|    }
//|
//|    private static void writeReducedResult(File file, String text) {
//|        try {
//|            File parent = file.getParentFile();
//|            if (parent != null) parent.mkdirs();
//|            Files.write(file.toPath(), text.getBytes(java.nio.charset.StandardCharsets.UTF_8),
//|                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
//|        } catch (Throwable ignored) {
//|        }
//|    }
//|    // </reduced-policy>

    private static boolean isWindows() {
        try {
            String os = System.getProperty("os.name");
            return os != null && os.toLowerCase().contains("windows");
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * Folder name used under %USERPROFILE%/.config for persistent DLL extraction.
      * Derived from branding name, sanitized for filesystem safety.
     */
    private static String getBrandedConfigFolderName() {
        String name = null;
        try {
            name = PROJECT_NAME;
        } catch (Throwable ignored) {
            name = null;
        }

        if (name == null) {
            name = "";
        }
        name = name.trim();
        if (name.isEmpty()) {
            return "app";
        }

        // Keep the branded name readable, but remove characters that are invalid in filenames
        // and might accidentally create subpaths.
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            // Windows-invalid: < > : " / \ | ? *
            if (c == '<' || c == '>' || c == ':' || c == '"' || c == '/' || c == '\\' || c == '|' || c == '?' || c == '*') {
                sb.append('-');
            } else {
                sb.append(c);
            }
        }

        String out = sb.toString().trim();
        // Windows also dislikes trailing dots/spaces in path segments.
        while (out.endsWith(".") || out.endsWith(" ")) {
            out = out.substring(0, out.length() - 1);
        }

        if (out.isEmpty()) {
            return "app";
        }
        return out;
    }

    static File getPreferredPersistentDllDir() {
        String userHome = null;
        try {
            userHome = System.getProperty("user.home");
        } catch (Throwable ignored) {
            userHome = null;
        }

        if (userHome == null) {
            userHome = "";
        }
        userHome = userHome.trim();

        if (userHome.isEmpty()) {
            // Extremely unlikely on Windows, but keep behavior predictable.
            return new File(new File(System.getProperty("java.io.tmpdir"), PROJECT_NAME), "dlls");
        }

        return new File(new File(new File(userHome, ".config"), getBrandedConfigFolderName()), "dlls");
    }

    /**
     * A PowerShell command that prints one path per line in UTF-8. Redirected output otherwise uses the OEM
     * code page, which garbles non-ASCII user names. Where policy blocks .NET calls (Constrained Language
     * Mode), it prints them that way.
     */
    static String printPathsCommand(String expression) {
        return "try { $p=@(" + expression + "); try { $b=[Text.Encoding]::UTF8.GetBytes($p -join [char]10); "
            + "[Console]::OpenStandardOutput().Write($b,0,$b.Length) } catch { $p } } catch { exit 1 }";
    }

    // <compatibility-policy>
    private static String getPowerShellExePath() {
        String root = null;
        try {
            root = System.getenv("SystemRoot");
        } catch (Throwable ignored) {
            root = null;
        }
        if (root != null) {
            root = root.trim();
        }
        if (root != null && !root.isEmpty()) {
            String p = root + "\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
            try {
                if (new File(p).isFile()) {
                    return p;
                }
            } catch (Throwable ignored) {
                // ignore
            }
        }
        return "powershell.exe";
    }

    private static class ExecResult {
        final int exitCode;
        final String output;

        ExecResult(int exitCode, String output) {
            this.exitCode = exitCode;
            this.output = output;
        }
    }

    private static boolean isDefenderExclusionPresentViaRegistry(String key, String path) {
        String wanted = normalizePathForDefenderExclusionCheck(path);
        if (wanted.isEmpty()) {
            return false;
        }

        // More robust than querying a single value name:
        // - Handles short/long path differences (canonicalization)
        // - Handles parent-folder exclusions (coverage)
        // - Handles entries that include trailing backslash or "\*" forms
        List<String> excluded = regListValueNamesInAnyView(key);
        if (excluded == null || excluded.isEmpty()) {
            return false;
        }

        for (String ex : excluded) {
            if (ex == null) {
                continue;
            }

            String candidate = normalizePathForDefenderExclusionCheck(ex);
            if (candidate.isEmpty()) {
                continue;
            }
            if (isPathCoveredByExclusion(candidate, wanted)) {
                return true;
            }
        }

        return false;
    }

    private static boolean isDefenderExclusionPresent(String exclusionsKey, String path) {
        // Check both:
        // 1) Registry (fast, no dependencies)
        // 2) Defender API (Get-MpPreference) because Windows Security can show exclusions that are not
        //    readable via our registry query approach (Tamper Protection / implementation differences).
        if (isDefenderExclusionPresentViaRegistry(exclusionsKey, path)) {
            return true;
        }

        return isDefenderExclusionPresentViaMpPreference(path);
    }

    private static boolean isDefenderExclusionPresentViaMpPreference(String path) {
        if (!isWindows()) {
            return false;
        }

        String wanted = normalizePathForDefenderExclusionCheck(path);
        if (wanted.isEmpty()) {
            return false;
        }

        String psExe = getPowerShellExePath();
        if (psExe == null || psExe.trim().isEmpty()) {
            return false;
        }

        // Print each exclusion on its own line. Avoid formatting noise.
        // IMPORTANT: Some systems require elevation to read ExclusionPath. We MUST NOT
        // trigger UAC prompts from a "check" method (it may be called in a polling loop).
        // So we only attempt the non-elevated query here and treat failures as "unknown/false".
        ExecResult r = execCommandCapture(new String[] {
            psExe,
            "-NoProfile",
            "-WindowStyle", "Hidden",
            "-ExecutionPolicy", "Bypass",
            "-Command",
            printPathsCommand("(Get-MpPreference).ExclusionPath")
        });
        if (r.exitCode != 0 || r.output == null) {
            return false;
        }

        String[] lines = r.output.split("\\r?\\n");
        for (String line : lines) {
            if (line == null) {
                continue;
            }
            String exclusion = normalizePathForDefenderExclusionCheck(line);
            if (exclusion.isEmpty()) {
                continue;
            }

            if (isPathCoveredByExclusion(exclusion, wanted)) {
                return true;
            }
        }

        return false;
    }

    private static boolean regValueExistsInAnyView(String key, String valueName) {
        // Try default view, then explicit 64-bit, then explicit 32-bit.
        ExecResult q0 = execCommandCapture(new String[] { getRegExePath(), "query", key, "/v", valueName });
        if (q0.exitCode == 0) {
            return true;
        }

        ExecResult q64 = execCommandCapture(new String[] { getRegExePath(), "query", key, "/v", valueName, "/reg:64" });
        if (q64.exitCode == 0) {
            return true;
        }

        ExecResult q32 = execCommandCapture(new String[] { getRegExePath(), "query", key, "/v", valueName, "/reg:32" });
        return q32.exitCode == 0;
    }

    private static String normalizePathForDefenderExclusionCheck(String path) {
        if (path == null) {
            return "";
        }
        String p = path.trim();
        if (p.isEmpty()) {
            return "";
        }

        // Strip a UTF-8 BOM if present (can appear at the start of captured PowerShell output).
        if (!p.isEmpty() && p.charAt(0) == '\uFEFF') {
            p = p.substring(1).trim();
        }

        // Strip wrapping quotes (common when parsing command output).
        if ((p.startsWith("\"") && p.endsWith("\"")) || (p.startsWith("'") && p.endsWith("'"))) {
            if (p.length() >= 2) {
                p = p.substring(1, p.length() - 1).trim();
            }
        }

        // Normalize separators.
        p = p.replace('/', '\\');

        // Strip a common wildcard suffix sometimes used in exclusions.
        if (p.endsWith("\\*")) {
            p = p.substring(0, p.length() - 2);
        }

        // Strip Win32 extended-length prefix (\?\ and \?\UNC\) if present.
        if (p.startsWith("\\\\?\\UNC\\")) {
            p = "\\\\" + p.substring("\\\\?\\UNC\\".length());
        } else if (p.startsWith("\\\\?\\")) {
            p = p.substring("\\\\?\\".length());
        }

        // Best-effort canonicalization to avoid mismatches like ".." segments.
        try {
            p = new File(p).getCanonicalPath();
        } catch (Throwable ignored) {
            // ignore
        }

        // Defender exclusions are typically stored without a trailing slash.
        while (p.endsWith("\\")) {
            // Keep root paths like C:\\ intact.
            if (p.length() <= 3 && p.charAt(1) == ':' && p.charAt(2) == '\\') {
                break;
            }
            // Keep UNC roots like \\\\server\\share intact.
            if (p.startsWith("\\\\")) {
                String rest = p.substring(2);
                int s1 = rest.indexOf('\\');
                if (s1 > 0) {
                    int s2 = rest.indexOf('\\', s1 + 1);
                    if (s2 < 0 && p.endsWith("\\")) {
                        // \\\\server\\share\\
                        break;
                    }
                }
            }
            p = p.substring(0, p.length() - 1);
        }

        return p;
    }

    /**
     * Enumerate value names under a registry key in default, 64-bit, and 32-bit views.
     * Returns an empty list if the key cannot be queried.
     */
    private static List<String> regListValueNamesInAnyView(String key) {
        if (!isWindows()) {
            return Collections.emptyList();
        }
        if (key == null || key.trim().isEmpty()) {
            return Collections.emptyList();
        }

        LinkedHashSet<String> out = new LinkedHashSet<String>();
        regListValueNamesFromQuery(out, new String[] { getRegExePath(), "query", key });
        regListValueNamesFromQuery(out, new String[] { getRegExePath(), "query", key, "/reg:64" });
        regListValueNamesFromQuery(out, new String[] { getRegExePath(), "query", key, "/reg:32" });
        return new ArrayList<String>(out);
    }

    private static void regListValueNamesFromQuery(Set<String> sink, String[] cmd) {
        if (sink == null || cmd == null) {
            return;
        }
        ExecResult r = execCommandCapture(cmd);
        if (r == null || r.exitCode != 0 || r.output == null) {
            return;
        }

        String[] lines = r.output.split("\\r?\\n");
        Pattern valueLine = Pattern.compile("^\\s*(.+?)\\s+REG_[A-Z0-9_]+\\s+.*$", Pattern.CASE_INSENSITIVE);
        for (String line : lines) {
            if (line == null) {
                continue;
            }
            String t = line.trim();
            if (t.isEmpty()) {
                continue;
            }
            // Skip the header line which is the key path.
            if (t.toUpperCase().startsWith("HKEY_")) {
                continue;
            }
            Matcher m = valueLine.matcher(line);
            if (m.matches()) {
                String name = m.group(1);
                if (name != null) {
                    String n = name.trim();
                    if (!n.isEmpty()) {
                        sink.add(n);
                    }
                }
            }
        }
    }

    /**
     * Returns true if an exclusion path covers the wanted path.
     * Defender exclusions are effectively folder-based, so an exclusion of a parent directory should
     * be treated as covering all children.
     */
    private static boolean isPathCoveredByExclusion(String exclusionPath, String wantedPath) {
        if (exclusionPath == null || wantedPath == null) {
            return false;
        }
        String exclusion = normalizePathForDefenderExclusionCheck(exclusionPath);
        String wanted = normalizePathForDefenderExclusionCheck(wantedPath);
        if (exclusion.isEmpty() || wanted.isEmpty()) {
            return false;
        }

        // Exact match (case-insensitive on Windows).
        if (exclusion.equalsIgnoreCase(wanted)) {
            return true;
        }

        // Parent directory match with boundary.
        String ex = exclusion;
        if (!ex.endsWith("\\")) {
            ex = ex + "\\";
        }
        String w = wanted;
        if (!w.endsWith("\\")) {
            w = w + "\\";
        }
        return w.regionMatches(true, 0, ex, 0, ex.length());
    }

    /**
     * Get parent path for walking up a directory tree.
     * Returns null when no parent exists.
     */
    private static String parentPath(String p) {
        if (p == null) {
            return null;
        }
        String s = normalizePathForDefenderExclusionCheck(p);
        if (s.isEmpty()) {
            return null;
        }

        // Stop at drive root (e.g. C:\).
        if (s.length() <= 3 && s.charAt(1) == ':' && s.charAt(2) == '\\') {
            return null;
        }

        // Stop at UNC share root (e.g. \\\\server\\share).
        if (s.startsWith("\\\\")) {
            String rest = s.substring(2);
            int s1 = rest.indexOf('\\');
            if (s1 > 0) {
                int s2 = rest.indexOf('\\', s1 + 1);
                if (s2 < 0) {
                    return null;
                }
            }
        }

        int idx = s.lastIndexOf('\\');
        if (idx <= 0) {
            return null;
        }
        return s.substring(0, idx);
    }

    private static String getRegExePath() {
        // Prefer absolute path to avoid path redirection weirdness.
        String root = null;
        try {
            root = System.getenv("SystemRoot");
        } catch (Throwable ignored) {
            root = null;
        }
        if (root != null) {
            root = root.trim();
        }
        if (root == null || root.isEmpty()) {
            return "reg.exe";
        }
        return root + "\\System32\\reg.exe";
    }

    private static ExecResult execCommandCapture(String[] command) {
        ProcessCapture.Result result = ProcessCapture.run(command, 60000);
        return new ExecResult(result.exitCode, result.output);
    }

    private static ExecResult execElevatedAndWait(String file, String parameters, int timeoutMs) {
        if (!isWindows()) {
            return new ExecResult(1, "Not running on Windows");
        }

        try {
            ShellAPI.SHELLEXECUTEINFO sei = new ShellAPI.SHELLEXECUTEINFO();
            // SEE_MASK_NOCLOSEPROCESS (0x00000040) - request process handle so we can wait
            sei.fMask = 0x00000040;
            sei.lpVerb = "runas";
            sei.lpFile = file;
            sei.lpParameters = parameters;
            // Hide the spawned process window (UAC prompt is separate and still appears).
            sei.nShow = 0; // SW_HIDE
            sei.write();

            boolean ok = Shell32.INSTANCE.ShellExecuteEx(sei);
            if (!ok) {
                int err = Kernel32.INSTANCE.GetLastError();
                // ERROR_CANCELLED (1223) is the common “user cancelled UAC” case.
                if (err == 1223) {
                    return new ExecResult(1, "UAC prompt was cancelled");
                }
                return new ExecResult(1, "ShellExecuteEx failed (GetLastError=" + err + ")");
            }

            sei.read();
            WinNT.HANDLE hProcess = sei.hProcess;
            if (hProcess == null) {
                return new ExecResult(1, "Elevated process handle missing");
            }

            int waitRes = Kernel32.INSTANCE.WaitForSingleObject(hProcess, timeoutMs > 0 ? timeoutMs : WinBase.INFINITE);
            // WAIT_TIMEOUT = 0x00000102
            if (waitRes == 0x00000102) {
                try { Kernel32.INSTANCE.CloseHandle(hProcess); } catch (Throwable ignored) {}
                return new ExecResult(1, "Timed out waiting for elevated process");
            }

            IntByReference exitCode = new IntByReference();
            boolean got = Kernel32.INSTANCE.GetExitCodeProcess(hProcess, exitCode);
            try { Kernel32.INSTANCE.CloseHandle(hProcess); } catch (Throwable ignored) {}

            if (!got) {
                int err = Kernel32.INSTANCE.GetLastError();
                return new ExecResult(1, "GetExitCodeProcess failed (GetLastError=" + err + ")");
            }

            int code = exitCode.getValue();
            return new ExecResult(code, "");
        } catch (Throwable t) {
            return new ExecResult(1, t.getClass().getName() + ": " + t.getMessage());
        }
    }

    // </compatibility-policy>
    // <reduced-policy>
//|    private static String normalizeReducedDefenderPath(String path) {
//|        if (path == null) return "";
//|        try {
//|            path = new File(path).getCanonicalPath();
//|        } catch (IOException ignored) {
//|            path = new File(path).getAbsolutePath();
//|        }
//|        while (path.length() > 3 && (path.endsWith("\\") || path.endsWith("/"))) {
//|            path = path.substring(0, path.length() - 1);
//|        }
//|        return path;
//|    }
//|
//|    private static boolean isReducedDefenderExclusionPresent(String path) {
//|        String wanted = normalizeReducedDefenderPath(path);
//|        if (wanted.isEmpty()) return false;
//|        String command = printPathsCommand("(Get-MpPreference).ExclusionPath");
//|        ReducedExecResult result = execReducedCommand(new String[] {
//|            getPowerShellExePathReduced(), "-NoProfile", "-NonInteractive", "-Command", command
//|        });
//|        if (!result.success) return false;
//|        String[] lines = result.output.split("\\r?\\n");
//|        for (String line : lines) {
//|            String exclusion = normalizeReducedDefenderPath(line.trim());
//|            if (wanted.equalsIgnoreCase(exclusion)
//|                    || (!exclusion.isEmpty() && wanted.toLowerCase(java.util.Locale.ROOT)
//|                        .startsWith((exclusion + "\\").toLowerCase(java.util.Locale.ROOT)))) return true;
//|        }
//|        return false;
//|    }
//|
//|    private static String getPowerShellExePathReduced() {
//|        String root = System.getenv("SystemRoot");
//|        if (root != null && !root.trim().isEmpty()) {
//|            File executable = new File(root, "System32\\WindowsPowerShell\\v1.0\\powershell.exe");
//|            if (executable.isFile()) return executable.getAbsolutePath();
//|        }
//|        return "powershell.exe";
//|    }
//|
//|    private static String quotePowerShellLiteral(String value) {
//|        return value != null ? value.replace("'", "''") : "";
//|    }
//|
//|    private static ReducedExecResult execReducedCommand(String[] command) {
//|        try {
//|            ProcessBuilder builder = new ProcessBuilder(command);
//|            builder.redirectErrorStream(true);
//|            Process process = builder.start();
//|            ByteArrayOutputStream output = new ByteArrayOutputStream();
//|            InputStream input = process.getInputStream();
//|            byte[] buffer = new byte[4096];
//|            int count;
//|            while ((count = input.read(buffer)) >= 0) output.write(buffer, 0, count);
//|            input.close();
//|            int exitCode = process.waitFor();
//|            return new ReducedExecResult(exitCode == 0, output.toString("UTF-8").trim());
//|        } catch (Throwable t) {
//|            return new ReducedExecResult(false, t.getClass().getSimpleName() + ": " + t.getMessage());
//|        }
//|    }
//|
//|    private static ReducedExecResult execReducedElevatedAndWait(String file, String parameters, int timeoutMs) {
//|        try {
//|            ShellAPI.SHELLEXECUTEINFO info = new ShellAPI.SHELLEXECUTEINFO();
//|            info.fMask = 0x00000040;
//|            info.lpVerb = "runas";
//|            info.lpFile = file;
//|            info.lpParameters = parameters;
//|            info.nShow = 0;
//|            info.write();
//|            if (!Shell32.INSTANCE.ShellExecuteEx(info)) {
//|                int error = Kernel32.INSTANCE.GetLastError();
//|                return new ReducedExecResult(false, error == 1223 ? "UAC prompt was cancelled" : "ShellExecuteEx failed: " + error);
//|            }
//|            info.read();
//|            WinNT.HANDLE process = info.hProcess;
//|            if (process == null) return new ReducedExecResult(false, "Elevated process handle missing");
//|            int wait = Kernel32.INSTANCE.WaitForSingleObject(process, timeoutMs);
//|            if (wait == 0x00000102) {
//|                Kernel32.INSTANCE.CloseHandle(process);
//|                return new ReducedExecResult(false, "Timed out waiting for elevated helper");
//|            }
//|            IntByReference exitCode = new IntByReference();
//|            boolean obtained = Kernel32.INSTANCE.GetExitCodeProcess(process, exitCode);
//|            Kernel32.INSTANCE.CloseHandle(process);
//|            if (!obtained) return new ReducedExecResult(false, "Could not read elevated helper exit code");
//|            return new ReducedExecResult(exitCode.getValue() == 0, "Elevated helper exit code " + exitCode.getValue());
//|        } catch (Throwable t) {
//|            return new ReducedExecResult(false, t.getClass().getSimpleName() + ": " + t.getMessage());
//|        }
//|    }
//|    // </reduced-policy>

    /**
     * Result of attempting to install the PreLaunchCommand.
     */
    private static class InstallResult {
        static final InstallResult SUCCESS = new InstallResult(true, null);
        static final InstallResult CANCELLED = new InstallResult(false, null);

        final boolean success;
        /** Null if the user cancelled. */
        final Failure failure;

        private InstallResult(boolean success, Failure failure) {
            this.success = success;
            this.failure = failure;
        }

        static InstallResult failed(Failure failure) {
            return new InstallResult(false, failure);
        }
    }

    /**
     * Install the PreLaunchCommand into instance.cfg (MultiMC/Prism), overwriting any existing command.
     */
    private static InstallResult installPreLaunchCommand(File instanceCfg, String command) {
        try {
            InstallResult closeResult = closeLaunchersBeforePreLaunchUpdate();
            if (!closeResult.success) {
                return closeResult;
            }

            // Read after closing: the launcher may flush settings on exit.
            List<String> lines = Files.readAllLines(instanceCfg.toPath(), StandardCharsets.UTF_8);
            List<String> updated = InstanceCfg.update(lines, command);
            ConfigFile.writeLines(instanceCfg.toPath(), updated);

            return InstallResult.SUCCESS;
            
        } catch (Exception e) {
            return InstallResult.failed(Failure.of(e, instanceCfg));
        }
    }

    /**
     * Install the PreLaunchCommand into instance.json (ATLauncher), overwriting any existing command.
     * Sets "enableCommands": true and "preLaunchCommand": "<command>" inside the "launcher" object.
     */
    private static InstallResult installPreLaunchCommandJson(File instanceJson, String command) {
        try {
            InstanceJson.parse(new String(Files.readAllBytes(instanceJson.toPath()), StandardCharsets.UTF_8));
            if (!AtLauncherSupport.ensureClosedInteractive(windows(), !command.isEmpty()))
                return InstallResult.CANCELLED;
            // Closing a launcher may flush its settings. Preserve those final changes.
            JsonObject root = InstanceJson.parse(new String(Files.readAllBytes(instanceJson.toPath()), StandardCharsets.UTF_8));
            ConfigFile.write(instanceJson.toPath(), InstanceJson.update(root, command));
            return InstallResult.SUCCESS;
        } catch (Exception e) {
            return InstallResult.failed(Failure.of(e, instanceJson));
        }
    }

    /**
     * Ensure launcher processes are fully closed before updating pre-launch command config.
     */
    private static InstallResult closeLaunchersBeforePreLaunchUpdate() {
        String[] imageNames = new String[] {"prismlauncher.exe", "multimc.exe"};
        final long timeoutMs = 10000L;

        try {
            saveRunningLaunchersForRestart();

            for (String imageName : imageNames) {
                killProcessesByImageName(imageName);
            }

            long deadline = System.currentTimeMillis() + timeoutMs;
            while (System.currentTimeMillis() < deadline) {
                List<String> stillRunning = new ArrayList<String>();
                for (String imageName : imageNames) {
                    if (ProcessUtils.isImageRunning(imageName)) {
                        stillRunning.add(imageName);
                    }
                }

                if (stillRunning.isEmpty()) {
                    return InstallResult.SUCCESS;
                }

                Thread.sleep(200);
                for (String imageName : stillRunning) {
                    killProcessesByImageName(imageName);
                }
            }

            List<String> stillRunning = new ArrayList<String>();
            for (String imageName : imageNames) {
                if (ProcessUtils.isImageRunning(imageName)) {
                    stillRunning.add(imageName);
                }
            }

            if (!stillRunning.isEmpty()) {
                return InstallResult.failed(Failure.launcherStillOpen(launcherNames(stillRunning)));
            }

            return InstallResult.SUCCESS;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return InstallResult.failed(Failure.other("Interrupted while closing launcher processes."));
        } catch (Exception e) {
            return InstallResult.failed(Failure.other("Failed to close launcher processes: " + e.getMessage()));
        }
    }

    static String launcherNames(List<String> imageNames) {
        return imageNames.stream().map(name -> name.equals("multimc.exe") ? "MultiMC" : "Prism Launcher")
            .collect(Collectors.joining(" and "));
    }

    /**
     * Save how to reopen the currently running launchers (PrismLauncher/MultiMC).
     */
    private static void saveRunningLaunchersForRestart() {
        try {
            List<ProcessUtils.ProcessInfo> launchers = ProcessUtils.findProcessesByImageNames(
                "prismlauncher.exe",
                "multimc.exe"
            );

            for (ProcessUtils.ProcessInfo proc : launchers) {
                String path = ProcessUtils.getProcessExecutablePath(proc.processId);
                if (path == null || path.trim().isEmpty()) {
                    continue;
                }
                List<String> command = launcherRestartCommand(path.trim(),
                    ProcessUtils.getProcessCommandLine(proc.processId),
                    ProcessUtils.getProcessWorkingDirectory(proc.processId));
                synchronized (savedLauncherCommandsForRestart) {
                    if (!savedLauncherCommandsForRestart.contains(command)) {
                        savedLauncherCommandsForRestart.add(command);
                    }
                }
            }
        } catch (Exception e) {
            // Best-effort capture only.
        }
    }

    /**
     * The command that reopens a launcher with the data folder it was using. Its other options are left out:
     * --launch, for example, would start a game.
     */
    static List<String> launcherRestartCommand(String executable, String commandLine, String workingDirectory) {
        List<String> command = new ArrayList<String>();
        command.add(executable);

        String dir = "";
        String[] args = Shell32Util.CommandLineToArgv(commandLine);
        for (int i = 1; i < args.length; i++) {
            if ((args[i].equals("-d") || args[i].equals("--dir")) && i + 1 < args.length) {
                dir = args[++i];
            } else if (args[i].startsWith("-d=") || args[i].startsWith("--dir=")) {
                dir = args[i].substring(args[i].indexOf('=') + 1);
            }
        }
        if (!dir.isEmpty()) {
            // The launcher makes its data folder the working directory, so that is where a relative path led.
            boolean absolute = new File(dir).isAbsolute();
            File dataDir = new File(absolute ? dir : workingDirectory);
            if (absolute ? dataDir.isDirectory()
                    : new File(dataDir, "prismlauncher.cfg").isFile() || new File(dataDir, "multimc.cfg").isFile()) {
                command.add("--dir");
                command.add(dataDir.getPath());
            }
        }
        return command;
    }

    /**
     * Relaunch previously closed launchers and clear the saved list.
     */
    private static void restartSavedLaunchersAfterConfirmation() {
        List<List<String>> toRestart;
        synchronized (savedLauncherCommandsForRestart) {
            toRestart = new ArrayList<List<String>>(savedLauncherCommandsForRestart);
            savedLauncherCommandsForRestart.clear();
        }

        for (List<String> command : toRestart) {
            try {
                File exe = new File(command.get(0));
                if (!exe.exists() || !exe.isFile()) {
                    continue;
                }
                ProcessBuilder pb = new ProcessBuilder(command);
                File parent = exe.getParentFile();
                if (parent != null && parent.isDirectory()) {
                    pb.directory(parent);
                }
                pb.start();
            } catch (Exception e) {
                // Continue restarting others.
            }
        }
    }

    /**
     * Kill all processes that match an image name (case-insensitive).
     */
    private static void killProcessesByImageName(String imageName) {
        if (imageName == null || imageName.trim().isEmpty()) {
            return;
        }

        // <compatibility-policy>
        try {
            // Do NOT use /T here: Prism/MultiMC child process trees can include running Minecraft java/javaw.
            // We only want to close the launcher executable itself.
            ProcessCapture.run(new String[]{"taskkill.exe", "/F", "/IM", imageName}, 10000);
        } catch (Exception e) {
            // Best-effort; presence check below determines whether this is acceptable.
        }
        // </compatibility-policy>
        // <reduced-policy>
//|        for (ProcessUtils.ProcessInfo process : ProcessUtils.findProcessesByImageNames(imageName)) {
//|            WinNT.HANDLE handle = WindowsNative.Kernel32Ex.INSTANCE.OpenProcess(
//|                WindowsNative.PROCESS_TERMINATE, false, process.processId);
//|            if (handle != null) {
//|                try {
//|                    WindowsNative.Kernel32Ex.INSTANCE.TerminateProcess(handle, 1);
//|                } finally {
//|                    WindowsNative.Kernel32Ex.INSTANCE.CloseHandle(handle);
//|                }
//|            }
//|        }
        // </reduced-policy>
    }

    /**
     * Extract and unescape JSON string value from a single-line key/value entry.
     */
    private static String extractJsonStringValue(String line) {
        if (line == null) {
            return "";
        }

        int colon = line.indexOf(':');
        if (colon < 0) {
            return "";
        }

        int startQuote = line.indexOf('"', colon + 1);
        if (startQuote < 0) {
            return "";
        }

        StringBuilder value = new StringBuilder();
        boolean escaping = false;
        for (int i = startQuote + 1; i < line.length(); i++) {
            char c = line.charAt(i);
            if (escaping) {
                switch (c) {
                    case 'n': value.append('\n'); break;
                    case 'r': value.append('\r'); break;
                    case 't': value.append('\t'); break;
                    case '"': value.append('"'); break;
                    case '\\': value.append('\\'); break;
                    default: value.append(c); break;
                }
                escaping = false;
                continue;
            }

            if (c == '\\') {
                escaping = true;
                continue;
            }

            if (c == '"') {
                break;
            }

            value.append(c);
        }

        return value.toString();
    }

    private static File resolveInstanceDirFromJar() {
        try {
            File jarFile = new File(getJarPath());
            File jarDir = jarFile.isFile() ? canonicalize(jarFile.getParentFile()) : null;
            if (jarDir == null) {
                return null;
            }
            return instanceRootFor(jarDir);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean isMcsrLauncherInstance(File instanceDir) {
        if (instanceDir == null || !instanceDir.isDirectory()) {
            return false;
        }
        File instanceJson = new File(instanceDir, "instance.json");
        if (!instanceJson.isFile()) {
            return false;
        }
        try {
            String json = new String(Files.readAllBytes(instanceJson.toPath()), java.nio.charset.StandardCharsets.UTF_8);
            JsonElement root = JsonParser.parseString(json);
            if (root == null || !root.isJsonObject()) {
                return false;
            }
            JsonObject obj = root.getAsJsonObject();
            JsonElement lwjgl = obj.get("lwjglVersion");
            return lwjgl != null && lwjgl.isJsonObject()
                && obj.has("minecraftVersion")
                && obj.has("displayName");
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * Info Mode: Print information about embedded DLLs.
     */
    private static int runInfoMode() {
        System.out.println("===========================================");
        System.out.println("  " + PROJECT_NAME + " v" + VERSION);
        System.out.println("===========================================");
        System.out.println();
        System.out.println("Bundler Version: " + VERSION);
        System.out.println();
        System.out.println("Embedded DLLs:");
        System.out.println("-------------------------------------------");
        
        try {
            String jarPath = getJarPath();
            File jarFile = new File(jarPath);
            
            if (!jarFile.isFile() || !jarPath.endsWith(".jar")) {
                System.out.println("  (Not running from JAR, cannot list embedded DLLs)");
                return 0;
            }

            JarFile jar = new JarFile(jarFile);
            try {
                Enumeration<JarEntry> entries = jar.entries();
                int count = 0;
                
                while (entries.hasMoreElements()) {
                    JarEntry entry = entries.nextElement();
                    String name = entry.getName();
                    
                    if (name.startsWith(DLL_RESOURCE_PATH) &&
                        (name.toLowerCase().endsWith(".dll") || name.toLowerCase().endsWith(".json"))) {
                        String dllName = name.substring(DLL_RESOURCE_PATH.length());
                        if (dllName.isEmpty() || dllName.contains("/")) {
                            continue;
                        }
                        
                        // Read DLL content and compute hash
                        InputStream in = jar.getInputStream(entry);
                        byte[] content = readAllBytes(in);
                        in.close();
                        
                        String sha512 = computeSha512(content);
                        long sizeBytes = content.length;
                        
                        System.out.println();
                        System.out.println("  Name:   " + dllName);
                        System.out.println("  Size:   " + formatSize(sizeBytes));
                        System.out.println("  SHA512: " + sha512);
                        
                        count++;
                    }
                }
                
                System.out.println();
                System.out.println("-------------------------------------------");
                System.out.println("Total: " + count + " DLL(s) embedded");
                
            } finally {
                jar.close();
            }
            
        } catch (Exception e) {
            System.err.println("Error reading JAR: " + e.getMessage());
            return 1;
        }
        
        return 0;
    }

    /**
     * Compute SHA-512 hash of byte array.
     */
    private static String computeSha512(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-512");
            byte[] hash = md.digest(data);
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return "ERROR";
        }
    }

    /**
     * Format byte size to human readable.
     */
    private static String formatSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format("%.2f KB", bytes / 1024.0);
        return String.format("%.2f MB", bytes / (1024.0 * 1024.0));
    }

    /**
     * Read all bytes from InputStream (Java 8 compatible).
     */
    private static byte[] readAllBytes(InputStream is) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] data = new byte[8192];
        int bytesRead;
        while ((bytesRead = is.read(data, 0, data.length)) != -1) {
            buffer.write(data, 0, bytesRead);
        }
        return buffer.toByteArray();
    }

    /**
     * Launcher Mode: Spawn a hidden watcher process and exit immediately.
     */
    private static int runLauncherMode() {
        // Start each run with a clean log file (watcher will append within this run).
        resetLogFilesForStartup();

        System.out.println("[" + PROJECT_NAME + "] Starting launcher mode");

        // Do this before the update check: a leftover watcher keeps the JAR open.
        takeWatcherTurn();

        if (!runInstancePrelaunchTxtChain()) {
            return 1;
        }

        try {
            String jarPath = getJarPath();
            System.out.println("[" + PROJECT_NAME + "] JAR path: " + jarPath);

            // Before spawning the watcher, optionally check GitHub releases for an update.
            // If an update is accepted, we download it, schedule an out-of-process replace,
            // and also schedule the watcher spawn from the updated JAR.
            // IMPORTANT: In pre-launch mode, returning a non-zero exit code prevents the
            // game from launching. We intentionally exit 1 when an update is scheduled so
            // the launcher stops here, giving the updater time to replace the JAR.
            try {
                launcherLog("[Updater] Starting update check...");
                boolean updateScheduled = Updater.maybeUpdateAndRescheduleWatcher(
                    PROJECT_NAME,
                    VERSION,
                    jarPath,
                    getCurrentJavaExecutablePath(),
                    System.getProperty("user.dir"),
                    new Updater.LogSink() {
                        @Override
                        public void log(String msg) {
                            launcherLog("[Updater] " + msg);
                        }
                    }
                );
                if (updateScheduled) {
                    // The JAR is replaced once this process ends, so the user must start the instance again.
                    windows().restart().show();
                    System.out.println("[" + PROJECT_NAME + "] Update scheduled; launcher exiting with code 1 to prevent game launch.");
                    launcherLog("[Updater] Update scheduled; exiting launcher with code 1.");
                    return 1;
                }

                launcherLog("[Updater] No update scheduled; continuing normal launch.");
            } catch (Throwable t) {
                // Non-fatal: if the updater fails for any reason, continue normally.
                System.err.println("[" + PROJECT_NAME + "] Update check failed (continuing): " + t.getMessage());
                launcherLog("[Updater] Skipped due to error: " + t.getClass().getSimpleName() + ": " + (t.getMessage() != null ? t.getMessage() : ""));
            }

            String workingDir = System.getProperty("user.dir");

            List<String> command = new ArrayList<String>();
            command.add(getCurrentJavaExecutablePath());
            command.add("-jar");
            command.add(jarArgument(jarPath, workingDir));
            command.add(WATCHER_ARG);
            String launcher = findLauncherArgument();
            if (launcher != null) {
                command.add(LAUNCHER_ARG);
                command.add(launcher);
            }
            Long started = findLaunchTime();
            if (started != null) {
                command.add(STARTED_ARG);
                command.add(started.toString());
            }

            ProcessBuilder pb = new ProcessBuilder(command);
            pb.directory(new File(workingDir));
            startWatcher(pb, new File(workingDir, "watcher-stdio.log"));
            launcherLog("[" + PROJECT_NAME + "] Watcher process started; it waits for the game's Java process");
            return 0;

        } catch (Exception e) {
            // The game must still start, although without the overlay.
            launcherLog("[" + PROJECT_NAME + "] ERROR: Failed to start the watcher process, so the game starts without "
                + PROJECT_NAME + ": " + e);
            return 0;
        }
    }

    /** The watcher must not inherit our output: ATLauncher waits until every process has closed it. */
    static Process startWatcher(ProcessBuilder pb, File stdioLog) throws IOException {
        pb.redirectErrorStream(true);
        try {
            return pb.redirectOutput(ProcessBuilder.Redirect.appendTo(stdioLog)).start();
        } catch (IOException e) {
            // The file is write-protected or in use. It only repeats injector.log.
            return pb.redirectOutput(ProcessBuilder.Redirect.appendTo(new File("NUL"))).start();
        }
    }

    /**
     * Execute each non-empty line in prelaunch.txt in the instance root folder.
     * Lines starting with '#', ';', or '//' are treated as comments.
     */
    private static boolean runInstancePrelaunchTxtChain() {
        File instanceRoot = resolveInstanceRootDir();
        if (instanceRoot == null) {
            return true;
        }

        String jarPath = safeGetJarPathOrNull();
        File prelaunchTxt = findPrelaunchTxt(instanceRoot, jarPath != null ? new File(jarPath).getParentFile() : null);
        if (!prelaunchTxt.isFile()) {
            return true;
        }

        System.out.println("[" + PROJECT_NAME + "] Executing prelaunch.txt chain...");

        try {
            int lineNo = 0;
            for (String line : readPrelaunchLines(Files.readAllBytes(prelaunchTxt.toPath()), ansiCharset())) {
                lineNo++;

                String trimmed = line.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                if (trimmed.startsWith("#") || trimmed.startsWith(";") || trimmed.startsWith("//")) {
                    continue;
                }

                System.out.println("[" + PROJECT_NAME + "] prelaunch.txt#" + lineNo + ": " + trimmed);

                int exit = runPrelaunchLine(trimmed, prelaunchTxt.getParentFile());
                if (exit != 0) {
                    System.err.println("[" + PROJECT_NAME + "] prelaunch.txt line " + lineNo + " failed with exit code: " + exit);
                    return false;
                }
            }

            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            System.err.println("[" + PROJECT_NAME + "] prelaunch.txt execution interrupted.");
            return false;
        } catch (Exception e) {
            System.err.println("[" + PROJECT_NAME + "] Failed to execute prelaunch.txt: " + (e.getMessage() != null ? e.getMessage() : e.toString()));
            return false;
        }
    }

    /**
     * prelaunch.txt in the instance root. Earlier versions took an instance folder named minecraft for the game
     * folder and used the file next to it, so that file still works when the instance has none.
     */
    static File findPrelaunchTxt(File instanceRoot, File jarDir) {
        File file = new File(instanceRoot, "prelaunch.txt");
        if (!file.isFile() && instanceRoot.equals(jarDir) && isMinecraftDir(jarDir)) {
            return new File(jarDir.getParentFile(), "prelaunch.txt");
        }
        return file;
    }

    /** Decodes prelaunch.txt as UTF-8, with or without a byte order mark, or else as ANSI text. */
    static List<String> readPrelaunchLines(byte[] bytes, Charset ansi) {
        int start = bytes.length >= 3 && bytes[0] == (byte) 0xEF && bytes[1] == (byte) 0xBB && bytes[2] == (byte) 0xBF ? 3 : 0;
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes, start, bytes.length - start)).toString();
        } catch (CharacterCodingException e) {
            text = new String(bytes, start, bytes.length - start, ansi);
        }
        return new BufferedReader(new StringReader(text)).lines().collect(Collectors.toList());
    }

    /** The default charset is the ANSI code page up to Java 17 and UTF-8 from Java 18. */
    private static Charset ansiCharset() {
        Charset charset = Charset.defaultCharset();
        try {
            return charset.equals(StandardCharsets.UTF_8) ? Charset.forName(System.getProperty("sun.jnu.encoding")) : charset;
        } catch (IllegalArgumentException e) {
            return charset;
        }
    }

    /**
     * Runs a prelaunch.txt line and returns its exit code.
     *
     * ATLauncher waits until every process has closed the output pipe it gave us. A program that the line leaves
     * running with `start` would inherit that pipe, so it gets a pipe of ours instead.
     */
    static int runPrelaunchLine(String line, File directory) throws IOException, InterruptedException {
        ProcessBuilder pb = prelaunchLineProcess(line);
        pb.directory(directory);
        pb.inheritIO();
        boolean relay = isStandardOutputPipe();
        if (relay) {
            pb.redirectOutput(ProcessBuilder.Redirect.PIPE);
            pb.redirectError(ProcessBuilder.Redirect.PIPE);
        }

        Process p = pb.start();
        if (!relay) {
            return p.waitFor();
        }
        Thread output = relayOutput(p.getInputStream(), System.out);
        Thread errors = relayOutput(p.getErrorStream(), System.err);
        int exit = p.waitFor();
        // These end at once unless a program is still running.
        output.join(250);
        errors.join(250);
        return exit;
    }

    private static boolean isStandardOutputPipe() {
        try {
            WindowsNative.Kernel32Ex kernel32 = WindowsNative.Kernel32Ex.INSTANCE;
            WinNT.HANDLE handle = kernel32.GetStdHandle(WindowsNative.STD_OUTPUT_HANDLE);
            return handle != null && kernel32.GetFileType(handle) == WindowsNative.FILE_TYPE_PIPE;
        } catch (LinkageError e) {
            return false; // See findLauncherArgument.
        }
    }

    /**
     * The launcher for the watcher's command line, or null.
     *
     * JNA cannot load where antivirus or an app control policy blocks its DLL. The game must still start then,
     * although without Toolscreen.
     */
    static String findLauncherArgument() {
        try {
            ProcessUtils.ProcessIdentity launcher = ProcessUtils.findLauncher();
            return launcher == null ? null : launcher.toString();
        } catch (LinkageError e) {
            return null;
        }
    }

    /** When this pre-launch command started, or null. The launcher starts the game after it. */
    static Long findLaunchTime() {
        try {
            return ProcessUtils.getProcessCreationTime(ProcessUtils.getCurrentProcessId());
        } catch (LinkageError e) {
            return null; // See findLauncherArgument.
        }
    }

    private static Thread relayOutput(InputStream in, java.io.PrintStream out) {
        Thread thread = new Thread(() -> {
            byte[] buffer = new byte[4096];
            try {
                int n;
                while ((n = in.read(buffer)) >= 0) {
                    out.write(buffer, 0, n);
                    out.flush();
                }
            } catch (IOException ignored) {
            }
        }, "EasyInject-prelaunch-output");
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    private static WatcherTurn takeWatcherTurn() {
        File instanceRoot = resolveInstanceRootDir();
        return WatcherTurn.take(PROJECT_NAME + "|"
            + normalizePathForCompare(String.valueOf(instanceRoot)).toLowerCase(java.util.Locale.ROOT), instanceRoot);
    }

    /** A watcher that waits for the game has the JAR open, and needs a moment to exit after takeWatcherTurn. */
    static void copyWithRetry(Path from, Path to) throws IOException {
        for (int attempt = 0; ; attempt++) {
            try {
                Files.copy(from, to, StandardCopyOption.REPLACE_EXISTING);
                return;
            } catch (IOException e) {
                if (attempt == 20) throw e;
                sleep(250);
            }
        }
    }

    /** With /S, cmd removes only the outer quotes added here. AutoRun commands still run: a line can depend on them. */
    static ProcessBuilder prelaunchLineProcess(String line) {
        return new ProcessBuilder("cmd.exe", "/S", "/C", "\"" + line + "\"");
    }

    /**
     * Resolve the instance root directory (where instance.cfg / instance.json typically lives).
     *
     * - The instance that the JAR's folder belongs to (see instanceRootFor).
     * - Falls back to the current working directory.
     */
    private static File resolveInstanceRootDir() {
        // Prefer jar location when available.
        try {
            String jarPath = getJarPath();
            if (jarPath != null && !jarPath.trim().isEmpty()) {
                File jarFile = new File(jarPath);
                File jarDir = jarFile.getParentFile();
                if (jarDir != null) {
                    File instanceRoot = instanceRootFor(jarDir);
                    if (instanceRoot.isDirectory()) {
                        return instanceRoot;
                    }
                }
            }
        } catch (Throwable ignored) {
            // Fall through.
        }

        // Fallback to working directory; if it's minecraft/.minecraft, return parent.
        try {
            File wd = new File(System.getProperty("user.dir"));
            if (wd.isDirectory()) {
                return instanceRootFor(wd);
            }
        } catch (Throwable ignored) {
            // ignore
        }

        return null;
    }

    /**
     * Watcher Mode: Wait for Java process and inject embedded DLLs.
     * Detects the target Minecraft process by matching working directory
     * to the instance directory where our JAR is located.
     */
    private static int runWatcherMode(ProcessUtils.ProcessIdentity launcher, long launchTime) {
        // Initialize file logging
        initLogging();

        try {
            log("[" + PROJECT_NAME + "] Starting watcher mode");

            String thisInstId = System.getenv("INST_ID");
            if (thisInstId == null) {
                thisInstId = "";
            }

        // Determine valid target directories from our JAR location.
        // The Minecraft process could be running from the instance root or from
        // its minecraft/.minecraft subfolder, and the JAR could be in either location.
        // We accept a match against any of them.
            Set<String> targetDirs = new java.util.TreeSet<String>(String.CASE_INSENSITIVE_ORDER);
            try {
                String jarPath = getJarPath();
                File jarFile = new File(jarPath);
                File jarDir = jarFile.getParentFile();
            
                // Add the instance root and both possible subfolders as valid targets
                if (jarDir != null) {
                    File instanceRoot = instanceRootFor(jarDir);
                    addTargetDirectory(targetDirs, instanceRoot);
                    File mcDir = new File(instanceRoot, "minecraft");
                    if (mcDir.isDirectory()) {
                        addTargetDirectory(targetDirs, mcDir);
                    }
                    File dotMcDir = new File(instanceRoot, ".minecraft");
                    if (dotMcDir.isDirectory()) {
                        addTargetDirectory(targetDirs, dotMcDir);
                    }
                }
            } catch (Exception e) {
                // Fall back to working directory
                targetDirs.add(normalizePathForCompare(System.getProperty("user.dir")));
            }

            log("[" + PROJECT_NAME + "] Target instance directories:");
            for (String dir : targetDirs) {
                log("[" + PROJECT_NAME + "]   - " + dir);
            }

            // Extract all embedded DLLs to the persistent branded DLL directory
            File dllExtractDir = getEmbeddedDllExtractDir();
            log("[" + PROJECT_NAME + "] Extracting embedded DLLs to: " + dllExtractDir.getAbsolutePath());
            PayloadInstaller.Result payload = extractEmbeddedDlls();
            
            if (payload.dlls().isEmpty()) {
                log("[" + PROJECT_NAME + "] No embedded DLLs found - exiting");
                closeLogging();
                return 1;
            }

            int ourPid = ProcessUtils.getCurrentProcessId();
            log("[" + PROJECT_NAME + "] Our PID: " + ourPid);
            log("[" + PROJECT_NAME + "] Parent PID: " + ProcessUtils.getParentProcessId(ourPid));
            log("[" + PROJECT_NAME + "] Launcher PID: " + (launcher != null ? String.valueOf(launcher.processId) : "unknown"));

            // Poll for a Java process whose working directory matches one of
            // our target directories. Do not wait for a visible window after
            // finding it: Vulkan can create its instance before that point,
            // which is too late for an injected implicit layer to participate
            // in the application's device dispatch chain.
            long startTime = System.currentTimeMillis();
            WatcherTurn turn = takeWatcherTurn();
            int javaProcessId;
            GameFinder finder = new GameFinder(targetDirs, thisInstId, launchTime,
                message -> log("[" + PROJECT_NAME + "] " + message));
            int pollCount = 0;

            while (true) {
                if (turn.isOver()) {
                    log("[" + PROJECT_NAME + "] Stopped by a newer launch or the installer");
                    closeLogging();
                    return 1;
                }

                javaProcessId = finder.find();
                pollCount++;
                if (javaProcessId != 0) {
                    // The first snapshot can catch a javaw.exe shim just
                    // before it creates its child. Take a fresh snapshot
                    // immediately before injection; this avoids the former
                    // window wait without ever attaching to a parent wrapper.
                    if (ProcessUtils.isStillTheJvm(javaProcessId)) {
                        break;
                    }
                    log("[" + PROJECT_NAME + "] PID " + javaProcessId +
                        " ended or started another JVM before injection; rescanning");
                }

                if (pollCount % 10 == 0) {
                    log("[" + PROJECT_NAME + "] Still searching... poll #" + pollCount + ", elapsed: "
                        + ((System.currentTimeMillis() - startTime) / 1000) + "s, Java processes: " + finder.javaProcessCount());
                }

                if (!shouldKeepWaiting(System.currentTimeMillis() - startTime, launcher)) {
                    log("[" + PROJECT_NAME + "] Timeout waiting for Java process in instance directories");
                    closeLogging();
                    return 1;
                }

                sleep(pollIntervalMs(System.currentTimeMillis() - startTime));
            }

            Long gameCreated = ProcessUtils.getProcessCreationTime(javaProcessId);
            // Never log the target's command line: it can contain the player's access token.
            log("[" + PROJECT_NAME + "] Target identified; injecting immediately without waiting for a window. Age of the game: "
                + (gameCreated == null ? "unknown" : ProcessUtils.ageMs(gameCreated) + " ms"));

            boolean complete = injectPayload(javaProcessId, payload);
            if (complete && gameCreated != null) {
                injectRestartedGame(finder, new ProcessUtils.ProcessIdentity(javaProcessId, gameCreated), gameCreated, payload, turn);
            }
            closeLogging();
            return complete ? 0 : 1;
        } catch (Throwable t) {
            log("[" + PROJECT_NAME + "] FATAL watcher error: " + t.getClass().getName() + ": " + t.getMessage());
            logThrowable(t);
            if (t instanceof LinkageError) {
                log("[" + PROJECT_NAME + "] Java could not load a helper DLL. The EXE version of " + PROJECT_NAME + " does not need it.");
            }
            closeLogging();
            return 1;
        }
    }

    /** Returns whether every DLL that belongs to this version is now in the game. */
    private static boolean injectPayload(int processId, PayloadInstaller.Result payload) {
        if (!payload.isUnchanged()) {
            log("[" + PROJECT_NAME + "] The DLL files were changed during the wait; extracting them again");
            PayloadInstaller.Result again = extractEmbeddedDlls();
            if (!again.dlls().isEmpty()) {
                payload = again;
            }
        }

        // The logger DLL has to be first.
        List<Path> dlls = new ArrayList<Path>();
        for (Path dll : payload.dlls()) {
            dlls.add(dll.getFileName().toString().equalsIgnoreCase(LOGGER_DLL_NAME) ? 0 : dlls.size(), dll);
        }

        int successCount = 0;
        for (Path dll : dlls) {
            log("[" + PROJECT_NAME + "] Injecting: " + dll.toAbsolutePath() + " (" + dll.toFile().length() + " bytes)");
            // The game soon creates its Vulkan device, so do not hold up the other DLLs for the logger.
            int waitMs = dll.getFileName().toString().equalsIgnoreCase(LOGGER_DLL_NAME) ? 300 : 3000;
            DllInjector.InjectionResult result = DllInjector.injectDllWithResult(processId, dll, waitMs,
                message -> log("[" + PROJECT_NAME + "] " + dll.getFileName() + ": " + message));
            if (result.success) {
                log("[" + PROJECT_NAME + "] Injected successfully: " + dll.getFileName());
                successCount++;
            } else {
                log("[" + PROJECT_NAME + "] Failed to inject " + dll.getFileName() + ": " + result.error);
                log("[" + PROJECT_NAME + "] Error code: " + result.errorCode);
            }
            if (result.gameExited) {
                log("[" + PROJECT_NAME + "] The game has ended, so nothing more is injected");
                break;
            }
        }

        for (String name : payload.missingDlls()) {
            log("[" + PROJECT_NAME + "] " + name + " could not be extracted, so it is not in the game");
        }
        int totalCount = payload.dlls().size() + payload.missingDlls().size();
        log("[" + PROJECT_NAME + "] Injection complete: " + successCount + "/" + totalCount + " DLLs injected");
        return successCount == totalCount;
    }

    /**
     * Mods such as lwjgl3ify and Cleanroom Relauncher restart the game in a second JVM, which needs the DLLs too.
     * Ends early when the game has ended or a newer launch takes over.
     */
    private static void injectRestartedGame(GameFinder finder, ProcessUtils.ProcessIdentity game, long gameCreated,
                                            PayloadInstaller.Result payload, WatcherTurn turn) {
        log("[" + PROJECT_NAME + "] Watching for " + RESTART_WAIT_SECONDS + " s in case a mod restarts the game in another JVM");
        long end = System.nanoTime() + RESTART_WAIT_SECONDS * 1_000_000_000L;
        finder.lookForRestart(gameCreated);
        boolean exited = false;
        while (System.nanoTime() < end) {
            sleep(LONG_WAIT_POLL_INTERVAL_MS);
            if (turn.isOver()) {
                log("[" + PROJECT_NAME + "] Stopped by a newer launch or the installer");
                return;
            }
            if (!exited && !game.isRunning()) {
                exited = true;
                end = Math.min(end, System.nanoTime() + RESTART_WAIT_AFTER_EXIT_SECONDS * 1_000_000_000L);
            }
            int processId = finder.find();
            if (processId != 0 && ProcessUtils.isStillTheJvm(processId)) {
                log("[" + PROJECT_NAME + "] The game was restarted in another JVM");
                injectPayload(processId, payload);
                return;
            }
        }
        log("[" + PROJECT_NAME + "] Watcher finished");
    }

    // The launcher and Java can name one folder differently when a junction or symlink leads to it.
    static void addTargetDirectory(Set<String> targetDirs, File dir) {
        targetDirs.add(normalizePathForCompare(dir.getAbsolutePath()));
        targetDirs.add(realPathForCompare(dir.getAbsolutePath()));
    }

    static boolean isTargetDirectory(Set<String> targetDirs, String dir) {
        return targetDirs.contains(normalizePathForCompare(dir)) || targetDirs.contains(realPathForCompare(dir));
    }

    private static String realPathForCompare(String path) {
        try {
            return normalizePathForCompare(new File(path.trim()).toPath().toRealPath().toString());
        } catch (IOException | RuntimeException e) {
            return normalizePathForCompare(path);
        }
    }

    // A wait this long is a download or a launch that was cancelled, and another game may be running by now.
    static int pollIntervalMs(long elapsedMs) {
        return elapsedMs <= TIMEOUT_SECONDS * 1000L ? POLL_INTERVAL_MS : LONG_WAIT_POLL_INTERVAL_MS;
    }

    static boolean shouldKeepWaiting(long elapsedMs, ProcessUtils.ProcessIdentity launcher) {
        if (elapsedMs <= TIMEOUT_SECONDS * 1000L) {
            return true;
        }
        return elapsedMs <= LAUNCHER_TIMEOUT_SECONDS * 1000L && launcher != null && launcher.isRunning();
    }

    private static void logThrowable(Throwable t) {
        if (t == null) {
            return;
        }
        try {
            StringWriter sw = new StringWriter();
            PrintWriter pw = new PrintWriter(sw);
            t.printStackTrace(pw);
            pw.flush();

            String[] lines = sw.toString().split("\\r?\\n");
            for (String line : lines) {
                log(line);
            }
        } catch (Exception ignored) {
            // Best effort logging only.
        }
    }

    /**
     * Extract all embedded DLLs from the JAR's dlls/ resource folder.
     */
    private static PayloadInstaller.Result extractEmbeddedDlls() {
        Map<String, byte[]> payloads = new LinkedHashMap<String, byte[]>();
        Set<String> expected = new LinkedHashSet<String>();
        File dllDir = getEmbeddedDllExtractDir();

        try {
            // Get the JAR file we're running from
            String jarPath = getJarPath();
            File jarFile = new File(jarPath);
            
            if (!jarFile.isFile() || !jarPath.endsWith(".jar")) {
                // Running from IDE/classes directory - try classpath resources
                System.out.println("[" + PROJECT_NAME + "] Not running from JAR, trying classpath...");
                return extractDllsFromClasspath(dllDir);
            }

            JarFile jar = new JarFile(jarFile);
            try {
                boolean hasMatchingArchitectureSpecificToolscreen =
                    jar.getJarEntry(DLL_RESOURCE_PATH + "Toolscreen_" + PAYLOAD_ARCH + ".dll") != null;
                Enumeration<JarEntry> entries = jar.entries();
                while (entries.hasMoreElements()) {
                    JarEntry entry = entries.nextElement();
                    String name = entry.getName();
                    
                    // Look for DLLs in the dlls/ folder
                    if (name.startsWith(DLL_RESOURCE_PATH) &&
                        (name.toLowerCase().endsWith(".dll") || name.toLowerCase().endsWith(".json"))) {
                        String dllName = name.substring(DLL_RESOURCE_PATH.length());
                        if (dllName.isEmpty() || dllName.contains("/")) {
                            continue; // Skip directories or nested files
                        }

                        if (hasMatchingArchitectureSpecificToolscreen && dllName.equalsIgnoreCase("Toolscreen.dll")) {
                            continue; // Ignore stale payloads from architecture-specific packaging inputs.
                        }

                        if (!isPayloadForArchitecture(dllName, PAYLOAD_ARCH)) {
                            continue;
                        }
                        
                        expected.add(installedPayloadName(dllName));
                        InputStream in = jar.getInputStream(entry);
                        try {
                            payloads.put(installedPayloadName(dllName), readFully(in));
                        } finally {
                            in.close();
                        }
                    }
                }
            } finally {
                jar.close();
            }
        } catch (Exception e) {
            log("[" + PROJECT_NAME + "] Error reading embedded DLLs: " + e);
        }

        return installPayloads(dllDir, payloads, expected);
    }

    private static PayloadInstaller.Result installPayloads(File dllDir, Map<String, byte[]> payloads, Set<String> expected) {
        PayloadInstaller.Result result = PayloadInstaller.install(dllDir.toPath(), payloads);
        for (String error : result.errors) {
            log("[" + PROJECT_NAME + "] " + error);
        }
        result.expected.addAll(expected);
        log("[" + PROJECT_NAME + "] Using payload files in: " + result.directory);
        return result;
    }

    private static byte[] readFully(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int bytesRead;
        while ((bytesRead = in.read(buffer)) != -1) {
            out.write(buffer, 0, bytesRead);
        }
        return out.toByteArray();
    }

    /**
     * Directory to extract embedded DLLs into.
     *
      * Desired location (per request): %USERPROFILE%/.config/<brand>/dlls
     *
     * If the directory can't be created (permissions, etc), this falls back to:
     * %TEMP%/<PROJECT_NAME>
     */
    private static File getEmbeddedDllExtractDir() {
        try {
            String userHome = System.getProperty("user.home");
            if (userHome != null) {
                userHome = userHome.trim();
            }

            if (userHome != null && !userHome.isEmpty()) {
                File dir = new File(new File(new File(userHome, ".config"), getBrandedConfigFolderName()), "dlls");
                if ((dir.exists() && dir.isDirectory()) || dir.mkdirs()) {
                    return dir;
                }
            }
        } catch (Throwable ignored) {
            // Fall through to temp fallback.
        }

        File tempFallback = new File(System.getProperty("java.io.tmpdir"), PROJECT_NAME);
        tempFallback.mkdirs();
        return tempFallback;
    }

    /**
     * Extract DLLs from classpath (when not running from JAR).
     */
    private static PayloadInstaller.Result extractDllsFromClasspath(File dllDir) {
        Map<String, byte[]> payloads = new LinkedHashMap<String, byte[]>();
        
        // Try to get DLLs from classpath
        String[] knownDlls = { LOGGER_DLL_NAME, "Toolscreen_" + PAYLOAD_ARCH + ".dll" };
        
        for (String dllName : knownDlls) {
            InputStream in = Main.class.getResourceAsStream("/" + DLL_RESOURCE_PATH + dllName);
            if (in != null) {
                try {
                    try {
                        payloads.put(installedPayloadName(dllName), readFully(in));
                    } finally {
                        in.close();
                    }
                } catch (IOException e) {
                    log("[" + PROJECT_NAME + "] Error reading " + dllName + ": " + e);
                }
            }
        }
        
        return installPayloads(dllDir, payloads, payloads.keySet());
    }

    private static String getJarPath() throws URISyntaxException {
        return new File(Main.class.getProtectionDomain()
            .getCodeSource()
            .getLocation()
            .toURI())
            .getAbsolutePath();
    }

    private static String safeGetJarPathOrNull() {
        try {
            String p = getJarPath();
            if (p == null) {
                return null;
            }
            p = p.trim();
            return p.isEmpty() ? null : p;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean hasArgument(String[] args, String arg) {
        for (String a : args) {
            if (a.equalsIgnoreCase(arg)) {
                return true;
            }
        }
        return false;
    }

    private static String getArgumentValue(String[] args, String arg) {
        if (args == null || arg == null) {
            return null;
        }
        for (int i = 0; i < args.length - 1; i++) {
            if (arg.equalsIgnoreCase(args[i])) {
                return args[i + 1];
            }
        }
        return null;
    }

    /**
     * Normalize path strings for reliable directory comparison:
     * - trim whitespace
     * - normalize separators and dot segments
     * - remove trailing slash/backslash (except drive/root paths)
     */
    private static String normalizePathForCompare(String path) {
        if (path == null) {
            return "";
        }

        String p = path.trim();
        if (p.isEmpty()) {
            return "";
        }

        try {
            p = new File(p).toPath().normalize().toAbsolutePath().toString();
        } catch (Exception ignored) {
            // Keep original string if normalization fails
        }

        // Unify separator style for robust string matching
        p = p.replace('\\', '/');

        // Strip trailing separators unless path is root-like (e.g. "C:/" or "/")
        while (p.length() > 1 && p.endsWith("/")) {
            if (p.matches("^[A-Za-z]:/$")) {
                break;
            }
            p = p.substring(0, p.length() - 1);
        }

        return p;
    }

    static boolean isLikelyMinecraftCommandLine(String commandLine) {
        if (commandLine == null || commandLine.trim().isEmpty()) {
            return false;
        }

        String lower = commandLine.toLowerCase(java.util.Locale.ROOT);
        for (String entry : MINECRAFT_COMMAND_LINE_MARKERS) {
            if (lower.contains(entry)) return true;
        }
        List<String> args = Arrays.asList(Shell32Util.CommandLineToArgv(lower));
        for (String arg : args) {
            if (isModLoaderClass(arg)) {
                return args.contains("--accesstoken");
            }
        }
        return false;
    }

    private static boolean isModLoaderClass(String arg) {
        for (String prefix : MOD_LOADER_PACKAGES) {
            if (arg.startsWith(prefix)) return true;
        }
        return false;
    }

    /** For a class in lower case. */
    static boolean isMinecraftMainClass(String name) {
        return Arrays.asList(MINECRAFT_COMMAND_LINE_MARKERS).contains(name) || isModLoaderClass(name);
    }

    // These changed their main classes several times. Their installers and servers use the same packages, but only
    // the game client gets an access token.
    private static final String[] MOD_LOADER_PACKAGES = {
        "net.minecraftforge.",
        "net.neoforged.",
        "com.gtnewhorizons.retrofuturabootstrap.",
        "com.cleanroommc.",
        "top.outlands.foundation.",
    };

    // Keep in step with LauncherSupport::isMinecraft in common/launcher_support.h.
    private static final String[] MINECRAFT_COMMAND_LINE_MARKERS = {
        "org.prismlauncher.entrypoint",
        "org.multimc.entrypoint",
        "mojangtricksinteldriversforperformance",
        "net.minecraft.client.main.main",
        "net.fabricmc.loader.impl.launch.knot.knotclient",
        "net.fabricmc.loader.launch.knot.knotclient",
        "org.quiltmc.loader.impl.launch.knot.knotclient",
        "net.minecraft.launchwrapper.launch",
        "cpw.mods.modlauncher.launcher",
        "cpw.mods.bootstraplauncher.bootstraplauncher",
    };

    private static void sleep(int ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** injector.log is in the instance root, which is the parent of a minecraft/.minecraft working directory. */
    static File injectorLogFile(String workingDirectory) {
        return new File(instanceRootFor(new File(workingDirectory)), LOG_FILE);
    }

    /**
     * Initialize file logging for watcher mode.
     */
    private static void initLogging() {
        try {
            String cwd = System.getProperty("user.dir");
            File logFile = injectorLogFile(cwd);
            // Append so that launcher/pre-launch logs written earlier in this run are preserved.
            // (The launcher truncates the file once at startup.)
            logWriter = new PrintWriter(new FileWriter(logFile, true));
            log("=== " + PROJECT_NAME + " v" + VERSION + " Watcher Log ===");
            log("Log file: " + logFile.getAbsolutePath());
            log("Working directory: " + cwd);
        } catch (Exception e) {
            System.err.println("Failed to initialize log file: " + e.getMessage());
        }
    }

    /**
     * Truncate (clear) log files at startup so each run begins with a fresh log. The previous injector.log is
     * kept as injector.log.old.
     *
     * Best-effort: failures are ignored (e.g. file locked by another process).
     */
    private static void resetLogFilesForStartup() {
        try {
            String cwd = System.getProperty("user.dir");
            File workingDir = new File(cwd);

            File injectorLog = injectorLogFile(cwd);

            // watcher-stdio.log is in the working directory we launch the watcher from.
            File watcherStdioLog = new File(workingDir, "watcher-stdio.log");

            keepOldLog(injectorLog);
            truncateFileBestEffort(injectorLog);
            truncateFileBestEffort(watcherStdioLog);
        } catch (Throwable ignored) {
            // ignore
        }
    }

    // Copied and not renamed, because an earlier watcher can still have the file open.
    static void keepOldLog(File log) {
        try {
            // Version 1.5.2 and earlier logged the game's command line, which can hold the account's access token.
            if (log.length() > 0
                && !new String(Files.readAllBytes(log.toPath()), StandardCharsets.ISO_8859_1).contains("Target command line:")) {
                Files.copy(log.toPath(), new File(log.getPath() + ".old").toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException | RuntimeException ignored) {
            // ignore
        }
    }

    private static void truncateFileBestEffort(File file) {
        if (file == null) {
            return;
        }

        try {
            Path p = file.toPath();
            try {
                Path parent = p.getParent();
                if (parent != null) {
                    Files.createDirectories(parent);
                }
            } catch (Throwable ignored) {
                // ignore
            }

            OutputStream os = null;
            try {
                os = Files.newOutputStream(p, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
            } finally {
                if (os != null) {
                    try { os.close(); } catch (Throwable ignored) {}
                }
            }
        } catch (Throwable ignored) {
            // ignore
        }
    }

    /**
     * Best-effort launcher logging to the same injector log file used by watcher mode.
     * This runs before watcher starts, so we do not reuse watcher-mode PrintWriter.
     */
    private static void launcherLog(String message) {
        String msg = message != null ? message : "";
        String timestamp;
        try {
            timestamp = dateFormat.format(new Date());
        } catch (Throwable ignored) {
            timestamp = "";
        }
        String line = (timestamp.isEmpty() ? "" : ("[" + timestamp + "] ")) + msg;

        // Console for visibility in launcher stdout.
        try {
            System.out.println(line);
        } catch (Throwable ignored) {
            // ignore
        }

        // Append to injector.log (best-effort).
        try {
            FileWriter fw = new FileWriter(injectorLogFile(System.getProperty("user.dir")), true);
            try {
                fw.write(line + System.lineSeparator());
            } finally {
                try { fw.close(); } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {
            // ignore
        }
    }

    /**
     * Close the log file.
     */
    private static void closeLogging() {
        if (logWriter != null) {
            logWriter.close();
            logWriter = null;
        }
    }

    /**
     * Log a message to both console and file.
     */
    private static void log(String message) {
        String timestamp = dateFormat.format(new Date());
        String line = "[" + timestamp + "] " + message;
        System.out.println(line);
        if (logWriter != null) {
            logWriter.println(line);
            logWriter.flush();
        }
    }
}
