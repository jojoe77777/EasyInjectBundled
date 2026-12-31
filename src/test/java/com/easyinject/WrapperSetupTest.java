package com.easyinject;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Installs into the settings of all launchers, in folders of their own. The commands are the ones of tests/launcher_parity_test.cpp. */
class WrapperSetupTest {
    private static final String OLD_JAR = "\\\"$INST_JAVA\\\" -jar \\\"$INST_DIR/Toolscreen.jar\\\" --prelaunch";
    private static final WrapperSetup.Result CLOSED = WrapperSetup.Result.SUCCESS;

    @TempDir Path temp;
    private File wrapperFolder;
    private String wrapper;

    @BeforeEach
    void createWrapperFolder() throws IOException {
        wrapperFolder = Files.createDirectories(temp.resolve("wrapper")).toFile();
        wrapper = wrapperFolder.getAbsolutePath().replace('\\', '/') + "/toolscreen-wrapper.exe";
    }

    private Path write(String path, String... lines) throws IOException {
        Path file = temp.resolve(path);
        Files.createDirectories(file.getParent());
        return Files.write(file, String.join("\n", lines).getBytes(StandardCharsets.UTF_8));
    }

    private static String read(Path file) throws IOException {
        return new String(Files.readAllBytes(file), StandardCharsets.UTF_8).replace("\r", "");
    }

    private WrapperSetup find(Path instanceFile) {
        return WrapperSetup.find(instanceFile.getParent().toFile(), "Toolscreen", () -> CLOSED, installing -> true);
    }

    private void install(Path instanceFile) {
        assertNull(find(instanceFile).findProblem(wrapperFolder));
        assertTrue(find(instanceFile).install(wrapperFolder).success);
        assertTrue(WrapperSetup.isActive(instanceFile.getParent().toFile()));
    }

    private void uninstall(Path instanceFile) {
        assertTrue(find(instanceFile).uninstall().success);
        assertFalse(WrapperSetup.isActive(instanceFile.getParent().toFile()));
    }

    // ---- Prism and MultiMC ----

    @Test
    void prismUsesTheLaunchersCommandsToo() throws IOException {
        write("prism/prismlauncher.cfg", "[General]", "ConfigVersion=1.2", "WrapperCommand=mangohud", "PostExitCommand=bye");
        Path cfg = write("prism/instances/a/instance.cfg", "[General]", "ConfigVersion=1.2", "name=a");
        String before = read(cfg) + "\n";
        install(cfg);
        String installed = read(cfg);
        assertEquals("[General]\nWrapperCommand=\"\\\"" + wrapper + "\\\"\"\nPostExitCommand=\"bye\"\nOverrideCommands=true\n"
            + "ConfigVersion=1.2\nname=a\n", installed);
        install(cfg);
        assertEquals(installed, read(cfg));
        uninstall(cfg);
        assertEquals(before, read(cfg));
    }

    @Test
    void multiMcIsUpgraded() throws IOException {
        write("mmc/multimc.cfg", "WrapperCommand=", "PreLaunchCommand=all");
        Path cfg = write("mmc/instances/a/instance.cfg", "name=\u00c4", "PreLaunchCommand=" + OLD_JAR, "OverrideCommands=true");
        install(cfg);
        assertEquals("[General]\nWrapperCommand=\\\"" + wrapper + "\\\"\nname=\u00c4\nPreLaunchCommand=all\nOverrideCommands=true\n", read(cfg));
        uninstall(cfg);
        assertEquals("[General]\nname=\u00c4\n", read(cfg));
    }

    /** MultiMC keeps Prism's ConfigVersion in an instance that comes from Prism, but writes and reads its own format. */
    @Test
    void anInstanceFromPrismInMultiMc() throws IOException {
        write("mmc/multimc.cfg", "WrapperCommand=");
        Path cfg = write("mmc/instances/a/instance.cfg", "ConfigVersion=1.2", "name=a", "OverrideCommands=true",
            "WrapperCommand=\"C:/My Tools/w.exe\" -x");
        install(cfg);
        assertEquals("name=a\nOverrideCommands=true\nWrapperCommand=\\\"" + wrapper + "\\\"\n", read(cfg));
        assertEquals("\"C:/My Tools/w.exe\" -x", ReplacedCommand.read(cfg.getParent().toFile()));
        install(cfg);
        uninstall(cfg);
        assertEquals("name=a\nOverrideCommands=true\nWrapperCommand=\\\"C:/My Tools/w.exe\\\" -x\n", read(cfg));
        assertNull(ReplacedCommand.read(cfg.getParent().toFile()));

        // Prism can have both files, and an instance can be in another folder.
        write("both/multimc.cfg", "");
        write("both/prismlauncher.cfg", "[General]", "ConfigVersion=1.2");
        for (String folder : new String[] { "both", "else" }) {
            cfg = write(folder + "/instances/a/instance.cfg", "[General]", "ConfigVersion=1.2", "name=a");
            install(cfg);
            assertTrue(read(cfg).contains("ConfigVersion=1.2\n") && read(cfg).contains("WrapperCommand=\"\\\"" + wrapper + "\\\"\"\n"));
        }
    }

    /** An old pre-launch command has nothing to do either if the wrapper command is in the settings for all instances. */
    @Test
    void theWrapperOfTheLauncherIsActiveToo() throws IOException {
        for (String own : new String[] { "", "OverrideCommands=true", "OverrideCommands=true\nWrapperCommand=",
                "OverrideCommands=true\nWrapperCommand=mangohud", "WrapperCommand=mangohud" }) {
            write("mmc/multimc.cfg", "WrapperCommand=\\\"" + wrapper + "\\\"");
            File instance = write("mmc/instances/a/instance.cfg", "name=a", own).getParent().toFile();
            assertEquals(!own.startsWith("OverrideCommands=true\nW"), WrapperSetup.isActive(instance), own);
            write("mmc/multimc.cfg", "WrapperCommand=mangohud");
            assertFalse(WrapperSetup.isActive(instance), own);
        }
        write("at/configs/ATLauncher.json", "{\"enableCommands\":true,\"wrapperCommand\":\"C:/toolscreen-wrapper.exe\"}");
        assertTrue(WrapperSetup.isActive(write("at/instances/a/instance.json", "{}").getParent().toFile()));
        assertTrue(WrapperSetup.isActive(write("at/instances/a/instance.json", "{\"launcher\":{\"enableCommands\":true}}").getParent().toFile()));
        for (String own : new String[] { "\"enableCommands\":false", "\"wrapperCommand\":\"mine\"" }) {
            assertFalse(WrapperSetup.isActive(write("at/instances/a/instance.json", "{\"launcher\":{" + own + "}}").getParent().toFile()));
        }
    }

    @Test
    void nothingChangesWhileTheLauncherIsOpen() throws IOException {
        Path cfg = write("prism/instances/a/instance.cfg", "[General]", "ConfigVersion=1.2");
        Path json = write("at/instances/a/instance.json", "{}");
        for (Path file : new Path[] { cfg, json }) {
            String before = read(file);
            WrapperSetup setup = WrapperSetup.find(file.getParent().toFile(), "Toolscreen", () -> WrapperSetup.Result.CANCELLED,
                installing -> false);
            assertFalse(setup.install(wrapperFolder).success);
            assertFalse(setup.uninstall().success);
            assertEquals(before, read(file));
        }
    }

    // ---- ATLauncher ----

    private JsonObject atInstall(String instance, String launcher) throws IOException {
        if (launcher != null) write("at/configs/ATLauncher.json", launcher);
        else Files.deleteIfExists(temp.resolve("at/configs/ATLauncher.json"));
        install(write("at/instances/a/instance.json", instance));
        return atInstance();
    }

    private JsonObject atInstance() throws IOException {
        return JsonParser.parseString(read(temp.resolve("at/instances/a/instance.json"))).getAsJsonObject();
    }

    private JsonObject atUninstall() throws IOException {
        uninstall(temp.resolve("at/instances/a/instance.json"));
        return atInstance().getAsJsonObject("launcher");
    }

    private static String wrapperOf(JsonObject instance) {
        return instance.getAsJsonObject("launcher").get("wrapperCommand").getAsString();
    }

    @Test
    void atLauncherInstallAndUninstall() throws IOException {
        if (wrapper.contains(" ")) return; // See aFolderWithASpaceNeedsAShortPath.
        for (String instance : new String[] { "{\"id\":\"1.16.1\"}", "{\"id\":\"1.16.1\",\"launcher\":{}}",
                "{\"id\":\"1.16.1\",\"launcher\":{\"wrapperCommand\":null,\"enableCommands\":null}}",
                "{\"id\":\"1.16.1\",\"launcher\":{\"enableCommands\":true,\"preLaunchCommand\":\"" + OLD_JAR + "\"}}" }) {
            JsonObject installed = atInstall(instance, null);
            assertEquals(wrapper, wrapperOf(installed));
            assertTrue(installed.getAsJsonObject("launcher").get("enableCommands").getAsBoolean());
            assertFalse(installed.getAsJsonObject("launcher").has("preLaunchCommand"));
            install(temp.resolve("at/instances/a/instance.json"));
            assertEquals(installed, atInstance());
            assertEquals(new JsonObject(), atUninstall());
            assertEquals("1.16.1", atInstance().get("id").getAsString());
        }
    }

    @Test
    void atLauncherReplacesOnlyTheWrapperCommand() throws IOException {
        if (wrapper.contains(" ")) return;
        String own = "{\"launcher\":{\"preLaunchCommand\":\"run\",\"enableCommands\":true,\"wrapperCommand\":\"a %command% b\","
            + "\"postExitCommand\":\"x\",\"memory\":4096},\"name\":\"\u65e5\u672c\"}";
        JsonObject installed = atInstall(own, null);
        assertEquals(wrapper, wrapperOf(installed));
        assertEquals("run", installed.getAsJsonObject("launcher").get("preLaunchCommand").getAsString());
        atUninstall();
        assertEquals(JsonParser.parseString(own), atInstance());
    }

    @Test
    void atLauncherHidesTheWrapperOfItsSettings() throws IOException {
        if (wrapper.contains(" ")) return;
        String general = "{\"enableCommands\":true,\"wrapperCommand\":\"general\",\"preLaunchCommand\":\"y\"}";
        JsonObject installed = atInstall("{}", general);
        assertEquals(wrapper, wrapperOf(installed));
        assertFalse(installed.getAsJsonObject("launcher").has("preLaunchCommand"));
        assertEquals(new JsonObject(), atUninstall());
        // A command that is turned off is not used.
        assertEquals(wrapper, wrapperOf(atInstall("{}", "{\"enableCommands\":false,\"wrapperCommand\":\"off\"}")));
        assertEquals(wrapper, wrapperOf(atInstall("{\"launcher\":{\"enableCommands\":false,\"wrapperCommand\":\"off\"}}", general)));
        String off = "{\"launcher\":{\"enableCommands\":false,\"wrapperCommand\":\"/toolscreen-wrapper.exe\"}}";
        assertFalse(WrapperSetup.isActive(write("at/instances/b/instance.json", off).getParent().toFile()));
    }

    /** What the player has turned off stays off, and uninstalling brings it back. */
    @Test
    void atLauncherCommandsThatAreTurnedOff() throws IOException {
        if (wrapper.contains(" ")) return;
        Path copy = temp.resolve("at/instances/a/instance.json.before-toolscreen");
        String[][] cases = { // The instance, the settings for all instances, and the commands of the instance after the installation.
            { "{}", "{\"enableCommands\":false,\"preLaunchCommand\":\"D:/gone.bat\"}", "cmd /c exit 0", null },
            { "{}", "{\"preLaunchCommand\":\"a\",\"postExitCommand\":\"\"}", "cmd /c exit 0", "cmd /c exit 0" },
            { "{\"enableCommands\":false,\"preLaunchCommand\":\"D:/gone.bat\",\"wrapperCommand\":\"mine\"}", "{}", null, null },
            { "{\"enableCommands\":null,\"postExitCommand\":\"x\",\"wrapperCommand\":null}", null, null, null },
            { "{\"enableCommands\":false,\"postExitCommand\":\"x\"}",
                "{\"enableCommands\":true,\"preLaunchCommand\":\"y\",\"postExitCommand\":\"z\"}", "cmd /c exit 0", "cmd /c exit 0" },
        };
        for (String[] test : cases) {
            String before = "{\"id\":\"1\",  \"launcher\":" + test[0] + "}";
            JsonObject expected = JsonParser.parseString(before).getAsJsonObject().getAsJsonObject("launcher");
            JsonObject installed = atInstall(before, test[1]);
            for (int i = 0; i < 2; i++) {
                JsonObject launcher = atInstance().getAsJsonObject("launcher");
                assertEquals(installed, atInstance());
                assertEquals(before, read(copy));
                assertEquals(wrapper, wrapperOf(installed));
                assertEquals(test[2], launcher.has("preLaunchCommand") ? launcher.get("preLaunchCommand").getAsString() : null);
                assertEquals(test[3], launcher.has("postExitCommand") ? launcher.get("postExitCommand").getAsString() : null);
                install(temp.resolve("at/instances/a/instance.json"));
            }
            assertEquals(expected, atUninstall());
            assertFalse(Files.exists(copy));
        }

        // An old setup that is turned off does not come back.
        atInstall("{\"launcher\":{\"enableCommands\":false,\"preLaunchCommand\":\"" + OLD_JAR + "\",\"postExitCommand\":\"x\"}}", null);
        assertEquals(JsonParser.parseString("{\"enableCommands\":false,\"postExitCommand\":\"x\"}"), atUninstall());

        // Commands that the player has set since then stay.
        atInstall("{\"launcher\":{\"enableCommands\":false,\"preLaunchCommand\":\"old\"}}", null);
        String own = "{\"enableCommands\":true,\"preLaunchCommand\":\"new\"";
        write("at/instances/a/instance.json", "{\"launcher\":" + own + ",\"wrapperCommand\":\"" + wrapper + "\"}}");
        assertEquals(JsonParser.parseString(own + "}"), atUninstall());
        assertFalse(Files.exists(copy));

        // The player has removed our wrapper and turned the commands off. What is left of ours is no command of the player.
        String general = "{\"preLaunchCommand\":\"y\"}";
        atInstall("{\"launcher\":{\"enableCommands\":false,\"preLaunchCommand\":\"cmd /c exit 0\"}}", general);
        assertEquals(JsonParser.parseString("{\"enableCommands\":false}"), atUninstall());

        // The player installs with commands turned on, turns them off, and installs again.
        String offLater = "\"preLaunchCommand\":\"P.bat\",\"wrapperCommand\":\"mine";
        atInstall("{\"launcher\":{\"enableCommands\":false," + offLater + " " + wrapper + "\"}}", null);
        assertEquals(JsonParser.parseString("{\"enableCommands\":false," + offLater + "\"}"), atUninstall());

        JsonObject on = atInstall("{\"launcher\":{\"enableCommands\":true," + offLater + "\"}}", null);
        on.getAsJsonObject("launcher").addProperty("enableCommands", false);
        atInstall(on.toString(), null);
        assertEquals(JsonParser.parseString("{\"enableCommands\":false," + offLater + "\"}"), atUninstall());

        // Only this instance has the commands of the launcher turned on.
        atInstall("{\"launcher\":{\"enableCommands\":true}}", "{\"enableCommands\":false,\"wrapperCommand\":\"g\"}");
        assertEquals(JsonParser.parseString("{\"enableCommands\":true,\"wrapperCommand\":\"g\"}"), atUninstall());

        // The other way round: what the player has now counts, and not the copy from before.
        atInstall("{\"launcher\":{\"enableCommands\":false,\"wrapperCommand\":\"old\"}}", null);
        atInstall("{\"launcher\":{\"enableCommands\":true,\"wrapperCommand\":\"new\"}}", null);
        assertEquals(JsonParser.parseString("{\"enableCommands\":true,\"wrapperCommand\":\"new\"}"), atUninstall());

        atInstall("{\"launcher\":{\"enableCommands\":false}}", general);
        atInstall("{\"launcher\":{}}", "{\"enableCommands\":true,\"wrapperCommand\":\"g\"}");
        assertEquals(new JsonObject(), atUninstall());

        // Our old pre-launch command had hidden the one of the settings.
        String settings = "{\"enableCommands\":false,\"preLaunchCommand\":\"D:/gone.bat\"}";
        JsonObject upgraded = atInstall("{\"launcher\":{\"enableCommands\":true,\"preLaunchCommand\":\"" + OLD_JAR + "\"}}", settings);
        assertEquals("cmd /c exit 0", upgraded.getAsJsonObject("launcher").get("preLaunchCommand").getAsString());
        assertEquals(new JsonObject(), atUninstall());

        // The settings have the same wrapper, but it is turned off.
        atInstall("{\"launcher\":{\"enableCommands\":true,\"wrapperCommand\":\"off\"}}", "{\"enableCommands\":false,\"wrapperCommand\":\"off\"}");
        assertEquals(JsonParser.parseString("{\"enableCommands\":true,\"wrapperCommand\":\"off\"}"), atUninstall());

        // Nothing to turn off, or the commands are on.
        atInstall("{}", "{\"enableCommands\":false}");
        assertFalse(Files.exists(copy));
        atInstall("{\"launcher\":{\"enableCommands\":true,\"preLaunchCommand\":\"run\"}}", general);
        assertFalse(Files.exists(copy));
    }

    @Test
    void aScriptInAtLauncherIsReplaced() throws IOException {
        if (wrapper.contains(" ")) return;
        String script = "{\"launcher\":{\"enableCommands\":true,\"wrapperCommand\":\"sh -c %\\\"command\\\"%\"}}";
        assertEquals(wrapper, wrapperOf(atInstall(script, null)));
        atUninstall();
        assertEquals(JsonParser.parseString(script), atInstance());
    }

    @Test
    void uninstallWithoutOurCommandsChangesNothing() throws IOException {
        String other = "{\"launcher\":{\"enableCommands\":true}}";
        write("at/instances/a/instance.json", other);
        atUninstall();
        assertEquals(JsonParser.parseString(other), atInstance());
    }

    // ---- The path ----

    @Test @EnabledOnOs(OS.WINDOWS)
    void aFolderWithASpaceNeedsAShortPath() throws IOException {
        File spaces = Files.createDirectories(temp.resolve("with a space \u00c4/wrapper")).toFile();
        String full = spaces.getAbsolutePath().replace('\\', '/') + "/toolscreen-wrapper.exe";
        assertEquals(full, WrapperSetup.commandPath(spaces, ""));
        assertEquals(full, WrapperSetup.commandPath(spaces, "$"));
        checkShortPath(spaces, " \t");
        checkShortPath(Files.createDirectories(temp.resolve("a$b/wrapper")).toFile(), "$");
        assertNull(WrapperSetup.commandPath(new File(spaces, "missing"), " "));
    }

    /** Windows can be set to create no short names. */
    private static void checkShortPath(File folder, String forbidden) throws IOException {
        String path = WrapperSetup.commandPath(folder, forbidden);
        System.out.println("Short path of " + folder + ": " + path);
        if (path == null) return;
        assertTrue(path.endsWith("/toolscreen-wrapper.exe") && path.indexOf(forbidden.charAt(0)) < 0, path);
        assertTrue(Files.isSameFile(folder.toPath(), new File(path).getParentFile().toPath()));
    }

    /** What each launcher gets. The EXE has to write the same, byte for byte. */
    @Test
    void theValuesOfAllLaunchers() {
        for (String[] user : new String[][] { { "Test User", "Test User" },
                { "\u041a\u0438\u0440\u0438\u043b\u043b \u00c41", "\\x41a\\x438\\x440\\x438\\x43b\\x43b \\xc4\\x31" } }) {
            String before = "C:/Users/";
            String after = "/.config/toolscreen/dlls/wrapper/toolscreen-wrapper.exe";
            String path = before + user[0] + after;
            List<String> none = new ArrayList<String>();
            List<String> prism = new ArrayList<String>();
            prism.add("ConfigVersion=1.2");
            assertEquals("WrapperCommand=\"\\\"" + before + user[1] + after + "\\\"\"", InstanceCfg.install(prism, none, path, "Toolscreen").get(1));
            assertEquals("WrapperCommand=\\\"" + path + "\\\"", InstanceCfg.install(none, none, path, "Toolscreen").get(1));
            assertEquals("\"" + path + "\"", WrapperCommand.forPath(path));
            JsonObject at = InstanceJson.parse(InstanceJson.install(new JsonObject(), null, path, "Toolscreen"));
            assertEquals(path, wrapperOf(at));
        }
    }

    // ---- Modrinth App ----

    private static final String CURRENT_SCHEMA = "CREATE TABLE settings(hook_wrapper TEXT, sandbox BLOB);"
        + "INSERT INTO settings VALUES('mangohud', jsonb('{\"mode\":\"never\"}'));"
        + "CREATE TABLE instances(id TEXT PRIMARY KEY, path TEXT);"
        + "CREATE TABLE instance_launch_overrides(instance_id TEXT PRIMARY KEY, overrides BLOB);"
        + "INSERT INTO instances VALUES('id1','own'),('id2','empty'),('id3','upgrade');"
        + "INSERT INTO instance_launch_overrides VALUES('id1',jsonb('{\"memory\":8192,\"hooks\":{\"pre_launch\":\"echo existing\","
        + "\"wrapper\":\"game\\\\ scope -f\",\"post_exit\":\"echo done\"}}'));"
        + "INSERT INTO instance_launch_overrides VALUES('id3',jsonb('{\"hooks\":{\"pre_launch\":\"" + OLD_JAR + "\"}}'))";

    private static final String OLD_SCHEMA = "CREATE TABLE settings(hook_wrapper TEXT); INSERT INTO settings VALUES(NULL);"
        + "CREATE TABLE profiles(path TEXT PRIMARY KEY, override_hook_pre_launch TEXT, override_hook_wrapper TEXT, memory INTEGER);"
        + "INSERT INTO profiles VALUES('own','echo existing','game\\ scope -f',1),('empty',NULL,NULL,2),"
        + "('upgrade','\"C:\\a b\\javaw.exe\" -jar \"C:\\a b\\Toolscreen.jar\" --prelaunch',NULL,3)";

    /** The app unpacks SQLite there. Not into the real folder of the user. */
    @BeforeAll
    static void useTemporarySqliteFolder() {
        if (System.getProperty("org.sqlite.tmpdir") == null) {
            System.setProperty("org.sqlite.tmpdir", System.getProperty("java.io.tmpdir"));
        }
    }

    private void sql(String text) throws Exception {
        try (Connection conn = DriverManager.getConnection("jdbc:sqlite:" + temp.resolve("app.db")); Statement st = conn.createStatement()) {
            for (String statement : text.split(";(?=\\s*(?:CREATE|INSERT|UPDATE|$))")) st.executeUpdate(statement);
        }
    }

    private String query(String text) throws Exception {
        try (Connection conn = DriverManager.getConnection("jdbc:sqlite:" + temp.resolve("app.db")); Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery(text)) {
            return rs.next() ? rs.getString(1) : null;
        }
    }

    private ModrinthApp modrinth(String name) throws IOException {
        ModrinthApp.Detection found = ModrinthApp.detect(Files.createDirectories(temp.resolve("profiles/" + name)).toFile(), "Toolscreen");
        assertNull(found.error);
        return found.instance;
    }

    private String overrides(String id) throws Exception {
        return query("SELECT json(overrides) FROM instance_launch_overrides WHERE instance_id='" + id + "'");
    }

    @Test
    void modrinthKeepsAllOtherSettings() throws Exception {
        sql(CURRENT_SCHEMA);
        String ours = "\\\"" + wrapper + "\\\"";
        String before = overrides("id1");
        for (int i = 0; i < 2; i++) {
            assertTrue(modrinth("own").install(wrapperFolder).success);
            assertEquals(before.replace("game\\\\ scope -f", ours), overrides("id1"));
        }
        assertTrue(modrinth("own").uninstall().success);
        assertEquals(before, overrides("id1"));

        assertTrue(modrinth("empty").install(wrapperFolder).success);
        assertEquals("{\"hooks\":{\"wrapper\":\"" + ours + "\"}}", overrides("id2"));
        assertTrue(modrinth("empty").uninstall().success);
        assertEquals("{}", overrides("id2"));
        // An empty hook hides the one of the settings.
        sql("UPDATE instance_launch_overrides SET overrides=jsonb('{\"hooks\":{\"wrapper\":\"\"}}') WHERE instance_id='id2'");
        assertTrue(modrinth("empty").install(wrapperFolder).success && modrinth("empty").uninstall().success);
        assertEquals("{\"hooks\":{\"wrapper\":\"\"}}", overrides("id2"));

        assertTrue(modrinth("upgrade").install(wrapperFolder).success);
        assertEquals("{\"hooks\":{\"wrapper\":\"" + ours + "\"}}", overrides("id3"));
    }

    @Test
    void modrinthBeforeTheEndOf2025() throws Exception {
        sql(OLD_SCHEMA);
        String hooks = "SELECT ifnull(override_hook_wrapper,'-')||'|'||ifnull(override_hook_pre_launch,'-') FROM profiles WHERE path='";
        String ours = "\"" + wrapper + "\"";
        for (String name : new String[] { "own", "own", "empty", "upgrade" }) assertTrue(modrinth(name).install(wrapperFolder).success);
        assertEquals(ours + "|echo existing", query(hooks + "own'"));
        assertEquals(ours + "|-", query(hooks + "empty'"));
        assertEquals(ours + "|-", query(hooks + "upgrade'"));
        for (String name : new String[] { "own", "empty" }) assertTrue(modrinth(name).uninstall().success);
        assertEquals("game\\ scope -f|echo existing", query(hooks + "own'"));
        assertEquals("-|-", query(hooks + "empty'"));
        assertNull(modrinth("empty").findProblem(wrapperFolder));
    }

    private boolean isSandboxed(String instance, String app) throws Exception {
        sql("UPDATE settings SET sandbox=" + (app == null ? "NULL" : "jsonb('" + app + "')"));
        sql("UPDATE instance_launch_overrides SET overrides=jsonb_set(overrides,'$.sandbox',json('" + instance + "')) WHERE instance_id='id1'");
        InstallerWindows.Failure problem = modrinth("own").findProblem(wrapperFolder);
        String before = overrides("id1");
        assertEquals(problem == null, modrinth("own").install(wrapperFolder).success);
        if (problem == null) return false;
        assertEquals(before, overrides("id1"));
        assertTrue(new InstallerWindows("Toolscreen", "1").failed(problem).plainText().contains("sandbox"));
        return true;
    }

    @Test
    void aSandboxedModrinthInstanceIsRefused() throws Exception {
        sql(CURRENT_SCHEMA);
        String never = "{\"mode\":\"never\"}", always = "{\"mode\":\"always\"}", unrecognized = "{\"mode\":\"unrecognized\"}";
        assertFalse(isSandboxed("{}", never));
        assertFalse(isSandboxed("{}", null));
        assertFalse(isSandboxed(never, always));
        assertTrue(isSandboxed("{}", always));
        assertTrue(isSandboxed("{}", unrecognized));
        assertTrue(isSandboxed(always, never));
        assertTrue(isSandboxed("{\"mode\":null,\"allow_network\":true}", always));
    }
}
