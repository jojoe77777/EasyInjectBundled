package com.easyinject;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** The same cases as in tests/instance_cfg_test.cpp: the EXE and the JAR change each other's setups. */
class WrapperCommandTest {
    static final String PATH = "C:/Users/Test User/.config/toolscreen/dlls/wrapper/toolscreen-wrapper.exe";
    private static final String OURS = "\"" + PATH + "\"";

    @Test
    void oursIsRecognizedBetweenOthers() {
        assertEquals(OURS, WrapperCommand.forPath(PATH));
        for (String old : new String[] { OURS, "D:\\old\\Toolscreen-Wrapper.EXE", "'C:\\a b\\toolscreen-wrapper.exe'",
                "\"C:\\\\a b\\\\toolscreen-wrapper.exe\"", OURS + " " + OURS }) {
            assertEquals("a \"b  c\" d", WrapperCommand.without("a \"b  c\" " + old + " d", false), old);
            assertEquals("a \"b  c\"", WrapperCommand.without("a \"b  c\"  " + old, false), old);
            assertTrue(WrapperCommand.contains(old, false), old);
        }
        String others = "C:/x/not-toolscreen-wrapper.exe toolscreen-wrapper.exe.bat";
        assertEquals(others, WrapperCommand.without(others, false));
        assertFalse(WrapperCommand.contains(others, false));
        assertEquals("My\\ Tool/a.exe \"x\\\"y\"",
            WrapperCommand.without("My\\ Tool/a.exe C:/My\\ Tool/toolscreen-wrapper.exe \"x\\\"y\"", true));
    }

    @Test
    void atLauncherSplitsAtWhiteSpace() {
        String path = "C:/Users/me/toolscreen-wrapper.exe";
        assertEquals("", WrapperCommand.withoutInAtLauncher(path));
        assertEquals("a %command% b", WrapperCommand.withoutInAtLauncher("a " + path + " %command% b"));
        assertEquals("a", WrapperCommand.withoutInAtLauncher("a \"C:/x y/toolscreen-wrapper.exe\""));
        assertEquals("%command% -b", WrapperCommand.withoutInAtLauncher("C:/O'Neil/toolscreen-wrapper.exe %command% -b"));
        assertTrue(WrapperCommand.containsInAtLauncher("C:/O'Neil/toolscreen-wrapper.exe %command% -b"));
        assertEquals("D:/a.exe -k", WrapperCommand.withoutInAtLauncher("D:/a.exe \"C:/x y/toolscreen-wrapper.exe\" -k"));
        // An apostrophe is no quote there.
        for (String own : new String[] { "D:/Bob's/run.exe", "C:/Users/O'Brien/w.exe -x" }) {
            assertEquals(own, WrapperCommand.withoutInAtLauncher(own + " C:/Users/O'Brien/toolscreen-wrapper.exe"));
            assertFalse(WrapperCommand.containsInAtLauncher(own));
        }
        assertFalse(WrapperCommand.containsInAtLauncher("sh -c %command%"));
    }

    @Test
    void onlyThePreLaunchCommandsOfOlderVersionsAreOurs() {
        for (String old : new String[] { "\"$INST_DIR/Toolscreen.exe\" --prelaunch", "\"$INST_DIR/toolscreen.EXE\"",
                "$INST_JAVA -jar Toolscreen-1.5.0-double-click-me.jar", "\"$INST_JAVA\" -jar \"../.minecraft/Toolscreen.jar\"",
                "\"C:\\Program Files\\Java\\bin\\javaw.exe\" -jar \"C:\\a b\\Toolscreen.jar\" --prelaunch",
                "\"C:\\a b\\Toolscreen.exe\" --prelaunch --run-prelaunch-chain-hex 65" }) {
            assertTrue(WrapperCommand.isOldPreLaunch(old, "Toolscreen", false), old);
            assertTrue(WrapperCommand.isOldPreLaunch(old, "Toolscreen", true), old);
        }
        for (String other : new String[] { "", "echo hi", "run.bat Toolscreen.exe", "Toolscreen.bat",
                "$INST_JAVA -jar other.jar Toolscreen.jar", "C:/Toolscreen/run.exe" }) {
            assertFalse(WrapperCommand.isOldPreLaunch(other, "Toolscreen", false), other);
        }
    }
}
