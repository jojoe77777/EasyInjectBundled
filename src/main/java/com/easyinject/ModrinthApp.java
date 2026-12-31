package com.easyinject;

import com.easyinject.InstallerWindows.Failure;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.File;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** An instance of Modrinth App, which keeps its settings in a database. Keep in step with common/modrinth.h. */
final class ModrinthApp extends WrapperSetup {
    private final File instanceDir;
    private final String profilePath;
    private final File dbFile;
    private final String brand;

    private ModrinthApp(File instanceDir, File dbFile, String brand) {
        this.instanceDir = instanceDir;
        this.profilePath = instanceDir.getName();
        this.dbFile = dbFile;
        this.brand = brand;
    }

    /** The detected instance, or the last database error when no candidate database held the profile. */
    static final class Detection {
        final ModrinthApp instance;
        final String error;

        private Detection(ModrinthApp instance, String error) {
            this.instance = instance;
            this.error = error;
        }
    }

    static Detection detect(File jarDir, String brand) {
        File dir = Main.instanceRootFor(Main.canonicalize(jarDir));
        File profilesDir = dir.getParentFile();
        if (profilesDir == null || !profilesDir.getName().equals("profiles")) return new Detection(null, null);

        String profilePath = dir.getName();
        String error = null;
        for (File dbFile : findDatabaseCandidates(profilesDir)) {
            try {
                if (databaseContainsProfile(dbFile, profilePath)) {
                    return new Detection(new ModrinthApp(dir, dbFile, brand), null);
                }
            } catch (Throwable t) {
                // UnsatisfiedLinkError from the SQLite natives is an Error, not an Exception.
                error = "Cannot read Modrinth database " + dbFile.getAbsolutePath() + ": " + describeThrowable(t);
                Main.log("[" + brand + "] " + error);
            }
        }
        return new Detection(null, error);
    }

    /**
     * Modrinth normally keeps app.db alongside profiles, but its custom data
     * directory setting moves profiles without moving the settings database.
     * These candidates mirror Modrinth's current Windows settings directory.
     */
    private static List<File> findDatabaseCandidates(File profilesDir) {
        Map<String, File> candidates = new LinkedHashMap<String, File>();
        File configDir = profilesDir.getParentFile();
        addDatabaseCandidate(candidates, configDir == null ? null : new File(configDir, "app.db"));
        addDatabaseCandidate(candidates, databaseInDirectory(System.getenv("THESEUS_CONFIG_DIR")));
        for (String root : new String[] { System.getenv("APPDATA"), System.getenv("LOCALAPPDATA") }) {
            addDatabaseCandidate(candidates, databaseInDirectory(root, "com.modrinth.theseus"));
            addDatabaseCandidate(candidates, databaseInDirectory(root, "ModrinthApp"));
        }
        return new ArrayList<File>(candidates.values());
    }

    private static File databaseInDirectory(String parent, String child) {
        return parent == null || parent.trim().isEmpty() ? null : new File(new File(parent), child + File.separator + "app.db");
    }

    private static File databaseInDirectory(String directory) {
        return directory == null || directory.trim().isEmpty() ? null : new File(directory, "app.db");
    }

    private static void addDatabaseCandidate(Map<String, File> candidates, File dbFile) {
        if (dbFile == null || !dbFile.isFile()) return;
        File canonical = Main.canonicalize(dbFile);
        candidates.put(canonical.getAbsolutePath().toLowerCase(), canonical);
    }

    private static boolean databaseContainsProfile(File dbFile, String profilePath) throws SQLException {
        try (Connection conn = openDatabase(dbFile, false)) {
            return readText(conn, usesCurrentSchema(conn) ? "SELECT path FROM instances WHERE path = ?"
                : "SELECT path FROM profiles WHERE path = ?", profilePath) != null;
        }
    }

    private static String describeThrowable(Throwable t) {
        String message = t.getMessage();
        return message == null || message.trim().isEmpty() ? t.getClass().getName() : t.getClass().getSimpleName() + ": " + message;
    }

    // Never create a database: a missing file means a wrong guess, not an empty Modrinth install.
    private static Connection openDatabase(File dbFile, boolean writable) throws SQLException {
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
        File dllDir = Main.getPreferredPersistentDllDir();
        File base = dllDir.getParentFile() != null ? dllDir.getParentFile() : dllDir;
        File sqliteDir = new File(base, "sqlite");
        if (sqliteDir.isDirectory() || sqliteDir.mkdirs()) {
            System.setProperty("org.sqlite.tmpdir", sqliteDir.getAbsolutePath());
        }
    }

    private static boolean usesCurrentSchema(Connection conn) throws SQLException {
        return hasColumn(conn, "instances", "path");
    }

    private static boolean hasColumn(Connection conn, String table, String column) throws SQLException {
        return readText(conn, "SELECT name FROM pragma_table_info(?) WHERE name = ?", table, column) != null;
    }

    /** The first column of the first row. Null when there is no row or no value. */
    private static String readText(Connection conn, String sql, String... values) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) ps.setString(i + 1, values[i]);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? rs.getString(1) : null;
            }
        }
    }

    /**
     * The hooks of an instance. The current database stores launch overrides as JSON, keyed by instance id. Keep the parsed
     * object, so that a change does not discard the user's other settings.
     */
    private static final class Hooks {
        final boolean currentSchema;
        final String instanceId;
        final JsonObject overrides;
        String wrapper;
        String preLaunch;

        Hooks(Connection conn, String profilePath) throws SQLException {
            currentSchema = usesCurrentSchema(conn);
            // Modrinth stores this column as SQLite JSONB. json(...) converts the binary representation back to text.
            String sql = currentSchema
                ? "SELECT instances.id, json(instance_launch_overrides.overrides) FROM instances LEFT JOIN instance_launch_overrides "
                    + "ON instance_launch_overrides.instance_id = instances.id WHERE instances.path = ?"
                : "SELECT override_hook_wrapper, override_hook_pre_launch FROM profiles WHERE path = ?";
            try (PreparedStatement ps = conn.prepareStatement(sql)) {
                ps.setString(1, profilePath);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) throw new SQLException("Modrinth instance '" + profilePath + "' not found in database.");
                    if (currentSchema) {
                        instanceId = rs.getString(1);
                        overrides = parseOverrides(rs.getString(2));
                        wrapper = readString(overrides.get("hooks"), "wrapper");
                        preLaunch = readString(overrides.get("hooks"), "pre_launch");
                    } else {
                        instanceId = null;
                        overrides = null;
                        wrapper = rs.getString(1);
                        preLaunch = rs.getString(2);
                    }
                }
            }
        }

        void write(Connection conn, String profilePath) throws SQLException {
            if (currentSchema) {
                JsonElement hooksElement = overrides.get("hooks");
                JsonObject hooks = hooksElement != null && hooksElement.isJsonObject() ? hooksElement.getAsJsonObject() : new JsonObject();
                put(hooks, "wrapper", wrapper);
                put(hooks, "pre_launch", preLaunch);
                if (hooks.entrySet().isEmpty()) overrides.remove("hooks");
                else overrides.add("hooks", hooks);
            }
            try (PreparedStatement ps = conn.prepareStatement(currentSchema
                    ? "INSERT INTO instance_launch_overrides (instance_id, overrides) VALUES (?, jsonb(?)) "
                        + "ON CONFLICT(instance_id) DO UPDATE SET overrides = excluded.overrides"
                    : "UPDATE profiles SET override_hook_wrapper = ?, override_hook_pre_launch = ? WHERE path = ?")) {
                ps.setString(1, currentSchema ? instanceId : wrapper);
                ps.setString(2, currentSchema ? overrides.toString() : preLaunch);
                if (!currentSchema) ps.setString(3, profilePath);
                ps.executeUpdate();
            }
        }

        private static void put(JsonObject hooks, String name, String value) {
            if (value != null) hooks.addProperty(name, value);
            else if (readString(hooks, name) != null) hooks.remove(name);
        }
    }

    private static JsonObject parseOverrides(String value) throws SQLException {
        if (value == null || value.trim().isEmpty() || value.trim().equals("null")) return new JsonObject();
        try {
            return JsonParser.parseString(value).getAsJsonObject();
        } catch (RuntimeException e) {
            throw new SQLException("Invalid Modrinth launch overrides JSON", e);
        }
    }

    private static String readString(JsonElement object, String name) {
        JsonElement value = object != null && object.isJsonObject() ? object.getAsJsonObject().get(name) : null;
        return value != null && value.isJsonPrimitive() ? value.getAsString() : null;
    }

    private interface SqlAction {
        Failure run(Connection conn) throws Exception;
    }

    private Failure withDatabase(boolean writable, SqlAction action) {
        if (!dbFile.exists()) {
            return Failure.modrinth("Modrinth App database not found at: " + dbFile.getAbsolutePath());
        }
        try (Connection conn = openDatabase(dbFile, writable)) {
            return action.run(conn);
        } catch (Throwable e) {
            return Failure.modrinth("Modrinth database error: " + describeThrowable(e));
        }
    }

    /** The app expands variables, in quotes too. */
    private static String path(File wrapperFolder) {
        return commandPath(wrapperFolder, "$");
    }

    /** Modrinth App refuses to start a sandboxed instance that has a wrapper command. */
    @Override
    Failure findProblem(File wrapperFolder) {
        if (path(wrapperFolder) == null) return Failure.dollarInPath(wrapperFolder);
        return withDatabase(false, conn -> {
            Hooks hooks = new Hooks(conn, profilePath);
            String mode = hooks.overrides == null ? null : readString(hooks.overrides.get("sandbox"), "mode");
            if (mode == null && hasColumn(conn, "settings", "sandbox")) {
                mode = readText(conn, "SELECT json_extract(sandbox, '$.mode') FROM settings LIMIT 1");
            }
            return mode == null || mode.equals("never") ? null : Failure.sandbox();
        });
    }

    @Override
    Result install(File wrapperFolder) {
        Failure problem = findProblem(wrapperFolder);
        return problem != null ? Result.failed(problem) : change(path(wrapperFolder));
    }

    @Override
    Result uninstall() {
        Result result = change(null);
        if (result.success) ReplacedCommand.remove(instanceDir);
        return result;
    }

    /**
     * Null uninstalls. The app takes a hook from its own settings while the instance has none. One transaction, so that no
     * change of the app gets lost between reading and writing.
     */
    private Result change(String path) {
        return Result.of(withDatabase(true, conn -> {
            try (Statement transaction = conn.createStatement()) {
                transaction.execute("BEGIN IMMEDIATE");
                Hooks hooks = new Hooks(conn, profilePath);
                String general = hasColumn(conn, "settings", "hook_wrapper")
                    ? readText(conn, "SELECT hook_wrapper FROM settings LIMIT 1") : null;
                general = general == null ? "" : WrapperCommand.without(general, true);
                boolean hasOurs = hooks.wrapper != null && WrapperCommand.contains(hooks.wrapper, true);
                String own = hooks.wrapper == null ? null : WrapperCommand.without(hooks.wrapper, true);
                boolean isOurs = hasOurs && own.isEmpty();
                if (path != null) {
                    new ReplacedCommand(own, isOurs).save(instanceDir);
                    hooks.wrapper = WrapperCommand.forPath(path);
                } else if (hasOurs) {
                    if (isOurs) own = ReplacedCommand.read(instanceDir);
                    hooks.wrapper = own != null && !own.isEmpty() && own.equals(general) ? null : own;
                }
                if (hooks.preLaunch != null && WrapperCommand.isOldPreLaunch(hooks.preLaunch, brand, true)) hooks.preLaunch = null;
                hooks.write(conn, profilePath);
                transaction.execute("COMMIT");
                return null;
            }
        }));
    }
}
