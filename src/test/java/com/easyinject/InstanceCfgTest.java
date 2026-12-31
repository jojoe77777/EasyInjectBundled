package com.easyinject;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** The same cases as in tests/instance_cfg_test.cpp. */
class InstanceCfgTest {
    private static final String PATH = WrapperCommandTest.PATH;
    private static final String PLAIN = "WrapperCommand=\\\"" + PATH + "\\\"";
    private static final String QT = "WrapperCommand=\"\\\"" + PATH + "\\\"\"";
    private static final String OLD = "PreLaunchCommand=\\\"$INST_DIR/Toolscreen.exe\\\" --prelaunch";
    private static final String OLD_JAR = "PreLaunchCommand=\\\"$INST_JAVA\\\" -jar \\\"../.minecraft/Toolscreen.jar\\\"";
    private static final String ENABLE = "OverrideCommands=true";
    private static final String VERSION = "ConfigVersion=1.2";
    private static final List<String> NONE = Collections.emptyList();

    private static List<String> lines(String... lines) {
        return Arrays.asList(lines);
    }

    private static List<String> install(List<String> lines, List<String> launcher) {
        return InstanceCfg.install(lines, launcher, PATH, "Toolscreen");
    }

    private static List<String> install(String... lines) {
        return install(lines(lines), NONE);
    }

    private static List<String> uninstall(List<String> lines, List<String> launcher) {
        return uninstall(lines, launcher, null);
    }

    private static List<String> uninstall(List<String> lines, List<String> launcher, String replaced) {
        return InstanceCfg.uninstall(lines, launcher, "Toolscreen", replaced);
    }

    @Test
    void valuesAreWrittenAsTheLauncherReadsThem() {
        String name = "C:/Users/\u041a\u0438\u0440\u0438\u043b\u043b \u00c41/x";
        assertEquals("\"C:/Users/\\x41a\\x438\\x440\\x438\\x43b\\x43b \\xc4\\x31/x\"", InstanceCfg.encodeQt(name));
        assertEquals("\"\\xc4\\x31\\x61/a\"", InstanceCfg.encodeQt("\u00c41a/a"));
        assertEquals("\"\\xd83d\\xde00\\x66\"", InstanceCfg.encodeQt("\ud83d\ude00f"));
        for (String text : new String[] { name, "a \"b\" \\ c; d, e=\t\n\u00011", "\ud83d\ude00 1", " x " }) {
            assertEquals(text, InstanceCfg.decodeQt(InstanceCfg.encodeQt(text)));
        }
        assertEquals("\"a b\" C:\\x ", InstanceCfg.decodeQt("\\\"a b\\\" C:\\\\x ; comment"));
        assertEquals("\u00c4", InstanceCfg.decodeQt("\"\u00c4\""));
        assertEquals("\"a#b\" C:\\x", InstanceCfg.value(lines("K=\\\"a\\#b\\\" C:\\\\x # comment"), "K"));
        assertEquals("WrapperCommand=\\\"C:/a\\#b/toolscreen-wrapper.exe\\\"",
            InstanceCfg.install(NONE, NONE, "C:/a#b/toolscreen-wrapper.exe", "Toolscreen").get(1));
    }

    @Test
    void installIsFirstInGeneralAndUninstallUndoesIt() {
        List<String> fresh = lines("[General]", "name=1.16.1", "JavaRealArchitecture=aarch64", "", "[UI]", "layout=saved");
        List<String> installed = lines("[General]", PLAIN, ENABLE, "name=1.16.1", "JavaRealArchitecture=aarch64", "", "[UI]", "layout=saved");
        assertEquals(installed, install(fresh, NONE));
        assertEquals(installed, install(installed, NONE));
        assertEquals(fresh, uninstall(installed, NONE));
        assertEquals(fresh, uninstall(fresh, NONE));
        assertEquals(lines("[General]", ENABLE), uninstall(lines("[General]", ENABLE), NONE));

        assertEquals(lines("[General]", QT, ENABLE, VERSION, "name=x"), install("[General]", VERSION, "name=x"));
        assertEquals(lines("[General]", QT, ENABLE, VERSION), install("[General]", QT, ENABLE, VERSION));
        assertEquals(lines("[General]", PLAIN, ENABLE, "name=legacy"), install("name=legacy"));
        assertEquals(lines("[General]", PLAIN, ENABLE, "[UI]", "layout=saved"), install("[UI]", "layout=saved"));
        assertEquals(lines("[UI]", "a=b", "[General]", PLAIN, ENABLE, "name=x"), install("[UI]", "a=b", "[General]", "name=x"));
        assertEquals(lines("[General]", PLAIN, ENABLE), install());
        assertEquals(lines("\uFEFF[General]", PLAIN, ENABLE, "; comment"), install("\uFEFF[General]", "; comment"));
        assertEquals(lines("\uFEFF[General]", PLAIN, ENABLE, "name=x"), install("\uFEFFname=x"));
        assertEquals(lines("OverrideLaunchCmd=true", "PostExitCommand=a", "[General]", PLAIN),
            install("OverrideLaunchCmd=true", "PostExitCommand=a", "[General]"));
    }

    @Test
    void anUpgradeReplacesTheOldPreLaunchCommand() {
        assertEquals(lines("[General]", PLAIN, ENABLE, "name=x"), install("[General]", OLD, ENABLE, "name=x"));
        assertEquals(lines("[General]", PLAIN, ENABLE), install("[General]", OLD_JAR, ENABLE));
        assertEquals(lines("[General]", QT, VERSION, ENABLE), install("[General]", VERSION, OLD_JAR, ENABLE));
        assertEquals(lines("[General]", QT, VERSION, ENABLE),
            install("[General]", VERSION, "PreLaunchCommand=\"\\\"$INST_DIR/Toolscreen.exe\\\" --prelaunch\"", ENABLE));
        assertEquals(lines("[General]", "name=x"), uninstall(lines("[General]", OLD, ENABLE, "name=x"), NONE));
        assertEquals(lines("[General]", ENABLE, "PostExitCommand=", "WrapperCommand=gamescope", "name=x"),
            uninstall(lines("[General]", OLD, ENABLE, "PostExitCommand=", "WrapperCommand=gamescope", "name=x"), NONE));
        // The installer once wrote into the section that happened to be last.
        List<String> misplaced = lines("[General]", "name=x", "[UI]", OLD, ENABLE, "layout=saved", "PreLaunchCommand=mine");
        assertEquals(lines("[General]", PLAIN, ENABLE, "name=x", "[UI]", "layout=saved", "PreLaunchCommand=mine"), install(misplaced, NONE));
        assertEquals(lines("[General]", "name=x", "[UI]", "layout=saved", "PreLaunchCommand=mine"), uninstall(misplaced, NONE));
    }

    @Test
    void oursReplacesOnlyTheWrapperCommand() {
        List<String> own = lines("[General]", VERSION, ENABLE, "PreLaunchCommand=\"echo \\\"hi\\\"\"", "WrapperCommand=\"gamescope -f --\"",
            "PostExitCommand=bye");
        List<String> installed = new ArrayList<String>(own);
        installed.set(4, QT);
        assertEquals(installed, install(own, NONE));
        assertEquals(installed, install(installed, NONE));
        assertEquals(own, uninstall(installed, NONE, "gamescope -f --"));
        // Older versions added ours to the command of the player.
        List<String> older = new ArrayList<String>(own);
        older.set(4, "WrapperCommand=\"gamescope -f -- \\\"" + PATH + "\\\"\"");
        assertEquals(installed, install(older, NONE));
        assertEquals(own, uninstall(older, NONE));

        assertEquals("gamescope -f --", InstanceCfg.currentWrapper(own).own());
        assertEquals("gamescope -f --", InstanceCfg.currentWrapper(older).own());
        assertTrue(InstanceCfg.currentWrapper(installed).isOurs());
        assertEquals("", InstanceCfg.currentWrapper(lines("[General]", ENABLE, "WrapperCommand=")).own());
        for (List<String> unused : Arrays.asList(lines(ENABLE), lines("WrapperCommand=off"), lines(PLAIN))) {
            assertNull(InstanceCfg.currentWrapper(unused).own());
            assertFalse(InstanceCfg.currentWrapper(unused).isOurs());
        }
    }

    @Test
    void theLaunchersCommandsAreCopiedAndGivenBack() {
        List<String> launcher = lines("[General]", VERSION, "WrapperCommand=mangohud", "PreLaunchCommand=\"a \\xc4\"", "PostExitCommand=");
        List<String> installed = install(lines("[General]", "name=x", "WrapperCommand=unused", "PostExitCommand=unused",
            "OverrideCommands=false"), launcher);
        assertEquals(lines("[General]", "PreLaunchCommand=a \u00c4", "name=x", PLAIN,
            "PostExitCommand=", ENABLE), installed);
        assertEquals(installed, install(installed, launcher));
        assertEquals(lines("[General]", "name=x"), uninstall(installed, launcher));
        List<String> changed = new ArrayList<String>(installed);
        changed.set(1, "PreLaunchCommand=mine");
        assertEquals(lines("[General]", "PreLaunchCommand=mine", "name=x", "PostExitCommand=", ENABLE),
            uninstall(changed, launcher));

        // Without a line for a command, the launcher uses its own one even if the instance overrides the commands.
        assertEquals(lines("[General]", PLAIN, "PreLaunchCommand=a \u00c4", ENABLE),
            install(lines(OLD, ENABLE), launcher));
        assertEquals(lines("[General]", ENABLE, PLAIN), install(lines("[General]", ENABLE, "WrapperCommand="), launcher));
        assertEquals(lines("[General]", ENABLE, "WrapperCommand="), uninstall(lines("[General]", ENABLE, PLAIN), launcher, ""));
        // Ours in the settings of the launcher does not start.
        List<String> ours = lines(QT, VERSION);
        assertEquals(lines("[General]", "WrapperCommand=", ENABLE), uninstall(install(lines("[General]"), ours), ours));
        assertEquals(lines("[General]", PLAIN, "PreLaunchCommand=", ENABLE), install(lines("[General]"), lines(OLD)));
    }

    @Test
    void anActiveWrapperIsRecognized() {
        assertTrue(InstanceCfg.usesWrapper(install(), lines()));
        assertTrue(InstanceCfg.usesWrapper(install("[General]", VERSION), lines()));
        assertFalse(InstanceCfg.usesWrapper(lines("[General]", QT, VERSION, "OverrideCommands=false"), lines()));
        assertFalse(InstanceCfg.usesWrapper(lines("[General]", QT, VERSION), lines()));
        assertFalse(InstanceCfg.usesWrapper(lines("[General]", ENABLE, "WrapperCommand=gamescope"), lines()));
    }
}
