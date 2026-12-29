package com.easyinject;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class WrapperLaunchTest {
    @TempDir Path temp;

    private File folder(String path) throws IOException {
        return Files.createDirectories(temp.resolve(path)).toFile();
    }

    private void write(File file, String text) throws IOException {
        Files.write(file.toPath(), text.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void theLauncherNamesTheInstance() throws IOException {
        File instance = folder("instances/a");
        File game = folder("instances/a/.minecraft");
        write(new File(instance, "instance.cfg"), "");
        assertEquals(instance, WrapperLaunch.instanceFolder(null, game));
        assertEquals(instance, WrapperLaunch.instanceFolder("", game));
        assertEquals(instance, WrapperLaunch.instanceFolder(temp.resolve("missing").toString(), game));
        assertEquals(folder("b"), WrapperLaunch.instanceFolder(temp.resolve("b").toString(), game));
    }

    @Test
    void onlyModrinthStopsASlowLaunch() throws IOException {
        assertTrue(WrapperLaunch.isModrinth(folder("profiles/a")));
        assertFalse(WrapperLaunch.isModrinth(folder("instances/a")));
        write(new File(folder("profiles/b"), "instance.cfg"), "");
        assertFalse(WrapperLaunch.isModrinth(folder("profiles/b")));
    }

    @Test @EnabledOnOs(OS.WINDOWS)
    void prelaunchTxtRunsAndCanStopTheLaunch() throws IOException {
        File instance = folder("instances/a b");
        File jar = new File(folder("wrapper"), "Toolscreen.jar");
        write(new File(folder("wrapper"), WrapperCommand.FILE_NAME), "");
        write(new File(folder("wrapper"), "no-update-check"), "");
        List<String> log = new ArrayList<String>();
        assertEquals(WrapperLaunch.CONTINUE, WrapperLaunch.run("Toolscreen", "1.0", jar, instance, "12", System.nanoTime(), log::add));

        write(new File(instance, "prelaunch.txt"), "# a comment\r\n\r\necho one> \"o n e.txt\"\r\necho two> two.txt\r\n");
        assertEquals(WrapperLaunch.CONTINUE, WrapperLaunch.run("Toolscreen", "1.0", jar, instance, "12", System.nanoTime(), log::add));
        assertTrue(new File(instance, "o n e.txt").isFile() && new File(instance, "two.txt").isFile());

        write(new File(instance, "prelaunch.txt"), "exit 3\r\necho three> three.txt\r\n");
        assertEquals(WrapperLaunch.PRELAUNCH_FAILED, WrapperLaunch.run("Toolscreen", "1.0", jar, instance, "12", System.nanoTime(), log::add));
        assertFalse(new File(instance, "three.txt").exists());
        assertFalse(new File(folder("wrapper"), "run").exists());
    }

    /** Older versions used the file beside an instance folder with this name. */
    @Test @EnabledOnOs(OS.WINDOWS)
    void prelaunchTxtBesideAnInstanceNamedMinecraftStillRuns() throws IOException {
        File game = folder("instances/minecraft/.minecraft");
        File jar = new File(folder("wrapper"), "Toolscreen.jar");
        write(new File(folder("instances/minecraft"), "instance.cfg"), "");
        write(new File(folder("instances"), "prelaunch.txt"), "echo beside> beside.txt\r\nexit 3\r\n");
        for (String fromLauncher : new String[] { folder("instances/minecraft").getPath(), null }) {
            File instance = WrapperLaunch.instanceFolder(fromLauncher, game);
            assertEquals(WrapperLaunch.PRELAUNCH_FAILED,
                WrapperLaunch.run("Toolscreen", "1.0", jar, instance, "12", System.nanoTime(), line -> { }));
            assertTrue(new File(folder("instances"), "beside.txt").delete());
        }
        write(new File(folder("instances/minecraft"), "prelaunch.txt"), "echo in> in.txt\r\nexit 3\r\n");
        assertEquals(WrapperLaunch.PRELAUNCH_FAILED,
            WrapperLaunch.run("Toolscreen", "1.0", jar, folder("instances/minecraft"), "12", System.nanoTime(), line -> { }));
        assertTrue(new File(folder("instances/minecraft"), "in.txt").isFile() && !new File(folder("instances"), "beside.txt").exists());
    }

    /** Modrinth App counts prelaunch.txt too. */
    @Test @EnabledOnOs(OS.WINDOWS)
    void aSlowPrelaunchTxtLeavesNoTimeForAnUpdateInModrinth() throws IOException {
        File jar = new File(folder("wrapper"), "Toolscreen.jar");
        write(new File(folder("wrapper"), WrapperCommand.FILE_NAME), "");
        for (String kind : new String[] { "profiles", "instances" }) {
            for (int seconds : new int[] { 65, 75 }) {
                List<String> log = new ArrayList<String>();
                long start = System.nanoTime() - TimeUnit.SECONDS.toNanos(seconds);
                assertEquals(WrapperLaunch.CONTINUE, WrapperLaunch.run("Toolscreen", "999.0", jar, folder(kind + "/a"), "12", start, log::add));
                assertEquals(kind.equals("profiles") && seconds == 75, log.get(0).contains("prelaunch.txt took too long"), kind + " " + log);
            }
        }
    }
}
