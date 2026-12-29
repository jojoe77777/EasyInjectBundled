package com.easyinject;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.easyinject.InstallerWindows.Failure;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.awt.Dimension;
import java.awt.Font;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.net.UnknownHostException;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.function.Predicate;

class InstallerWindowsTest {
    private final InstallerWindows windows = new InstallerWindows("Toolscreen", "1.5.4");

    @TempDir Path temp;

    private static Predicate<String> upTo(int length) {
        return text -> text.length() <= length;
    }

    @Test
    void aFileThatCannotBeReplacedIsNamed() {
        File file = temp.resolve("instance.cfg").toFile();
        // The failed file can be a temporary one next to it.
        String text = windows.failed(Failure.of(new AccessDeniedException("other.tmp"), file)).plainText();
        assertEquals("Toolscreen could not be installed\n\nAccess to instance.cfg was denied. Close the program that is currently "
            + "using it (or restart your pc), then try again.\n\n" + file.getAbsolutePath(), text);
        assertTrue(windows.uninstallFailed(Failure.of(new AccessDeniedException("x"), file)).plainText()
            .startsWith("Toolscreen could not be uninstalled\n\nAccess to instance.cfg was denied."));
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void aLockedFileIsRecognizedInEveryLanguageOfWindows() throws Exception {
        Path source = Files.write(temp.resolve("source.jar"), new byte[10]);
        Path target = Files.write(temp.resolve("Toolscreen.jar"), new byte[10]);
        try (RandomAccessFile open = new RandomAccessFile(target.toFile(), "rw")) {
            IOException e = assertThrows(IOException.class,
                () -> Files.copy(source, target, StandardCopyOption.REPLACE_EXISTING));
            assertTrue(windows.failed(Failure.of(e, target.toFile())).plainText().contains("Access to Toolscreen.jar was denied."),
                e.toString());
        }
    }

    @Test
    void otherFailuresGiveTheReason() {
        File file = temp.resolve("instance.json").toFile();
        assertTrue(windows.failed(Failure.of(new IllegalArgumentException("Instance JSON must be an object"), file)).plainText()
            .endsWith("\n\nSomething went wrong: Instance JSON must be an object"));
        assertTrue(windows.failed(Failure.of(new NoSuchFileException("instance.json"), file)).plainText()
            .endsWith("Something went wrong: NoSuchFileException: instance.json"));
        assertTrue(windows.failed(Failure.launcherStillOpen("MultiMC")).plainText()
            .endsWith("\n\nMultiMC did not close. Close the launcher, then try the Toolscreen installation again."));
        assertTrue(windows.failed(Failure.modrinth("database is locked")).plainText()
            .endsWith("\n\nToolscreen could not read this instance from Modrinth App.\n\ndatabase is locked"));
        assertEquals("Prism Launcher and MultiMC", Main.launcherNames(Arrays.asList("prismlauncher.exe", "multimc.exe")));
    }

    @Test
    void aReasonIsOneShortSentence() {
        assertEquals("UnknownHostException: github.com", InstallerWindows.reason(new UnknownHostException("github.com")));
        assertEquals("HTTP 404", InstallerWindows.reason(new IOException("HTTP 404")));
        assertEquals("OutOfMemoryError", InstallerWindows.reason(new OutOfMemoryError()));
        assertEquals("The update did not work\n\nCannot write to C:\\x. The game starts with version 1.5.4.",
            windows.updateFailed("Cannot write to C:\\x").plainText());
        assertEquals("The update did not work\n\nPlease try again. The game starts with version 1.5.4.",
            windows.updateFailed("Please try\n again.").plainText());
        StringBuilder page = new StringBuilder("HTTP 502: ");
        for (int i = 0; i < 1000; i++) page.append("<p>x</p>\n");
        assertTrue(windows.downloadFailed(page.toString()).plainText().length() < 500);
    }

    @Test
    void onlyTheFolderIsExcluded() {
        assertTrue(windows.defender("C:\\dlls").plainText().contains("Toolscreen loads its own DLLs into Minecraft, but"));
        assertTrue(windows.defenderManual("C:\\dlls", () -> {}).plainText()
            .contains("and add this entry:\n\nFolder C:\\dlls\n\nOn a work"));
    }

    @Test
    void anInstanceThatCannotUseAWrapperCommandIsExplained() {
        String title = "Toolscreen could not be installed\n\n";
        File folder = temp.toFile();
        assertEquals(title + "Modrinth App runs this instance in a sandbox, and Toolscreen can\u2019t load there. Turn off sandboxing "
            + "for this instance, then try again.", windows.failed(Failure.sandbox()).plainText());
        assertEquals(title + "The wrapper command in ATLauncher contains %\"command\"%, and Toolscreen can\u2019t be combined with it. "
            + "Remove that command, then try again.", windows.failed(Failure.wrapperScript()).plainText());
        assertEquals(title + "ATLauncher can\u2019t use the folder of Toolscreen, because its path has a space:\n\n" + folder,
            windows.failed(Failure.spaceInPath(folder)).plainText());
        assertEquals(title + "The launcher can\u2019t use the folder of Toolscreen, because its path has a $:\n\n" + folder,
            windows.failed(Failure.dollarInPath(folder)).plainText());
    }

    @Test
    void sizesAreInMegabytes() {
        assertEquals("12.4 MB of 22.4 MB", InstallerWindows.amount(13002343, 23488102));
        assertEquals("12.4 MB", InstallerWindows.amount(13002343, -1));
    }

    @Test
    void aLongPathKeepsItsDriveAndLastTwoParts() {
        String path = "C:\\Users\\Player\\AppData\\Roaming\\PrismLauncher\\instances\\Speedrun 1.16.1";
        assertEquals(path, InstallerDialog.shortenPath(path, upTo(100)));
        assertEquals("C:\\Users\\Player\\\u2026\\instances\\Speedrun 1.16.1", InstallerDialog.shortenPath(path, upTo(45)));
        assertEquals("C:\\\u2026\\instances\\Speedrun 1.16.1", InstallerDialog.shortenPath(path, upTo(30)));
        assertEquals("C:\\\u2026\\instances\\Spee\u202616.1", InstallerDialog.shortenPath(path, upTo(24)));
        assertEquals("\\\\nas\\games\\\u2026\\instances\\a", InstallerDialog.shortenPath("\\\\nas\\games\\mc\\prism\\instances\\a", upTo(26)));
        assertEquals("/\u2026/instances/a", InstallerDialog.shortenPath("/home/player/prism/instances/a", upTo(15)));
        String name = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assertTrue(InstallerDialog.shortenPath("D:\\" + name, upTo(15)).matches("D:\\\\a+\u2026a+"));
    }

    @Test
    void pathsWrapAfterTheirSeparators() {
        String path = "C:\\one two\\three.jar";
        assertEquals("C:\\one two\\".length(), InstallerDialog.lineEnd(path, 0, 13, true));
        assertEquals(path.length(), InstallerDialog.lineEnd(path, 11, 99, true));
        // Without a separator the line ends anywhere, but never without a letter.
        assertEquals(5, InstallerDialog.lineEnd("aaaaaaaaaa", 0, 5, true));
        assertEquals(1, InstallerDialog.lineEnd("aaaaaaaaaa", 0, 0, true));

        assertEquals("one ".length(), InstallerDialog.lineEnd("one two three", 0, 6, false));
        assertEquals("one two ".length(), InstallerDialog.lineEnd("one two three", 0, 7, false));
        assertEquals("open ".length(), InstallerDialog.lineEnd("open C:\\Users\\a", 0, 9, false));
        assertEquals("C:\\Users\\".length(), InstallerDialog.lineEnd("C:\\Users\\aaaaaaaaaa", 0, 12, false));
    }

    @Test
    void anotherFontShowsWhatFigtreeDoesNotHave() throws Exception {
        try (InputStream in = getClass().getResourceAsStream("/fonts/Figtree-Regular.ttf")) {
            Font figtree = Font.createFont(Font.TRUETYPE_FONT, in).deriveFont(14f);
            assertSame(figtree, InstallerDialog.fontFor('A', figtree));
            Font other = InstallerDialog.fontFor('\u0416', figtree);
            assertTrue(other.canDisplay('\u0416'), other.toString());
            assertEquals(14f, other.getSize2D());
        }
    }

    @Test
    void aWindowGetsTallerForAnUnusualName() {
        BufferedImage normal = paint(windows.uninstalled(new File("a")));
        BufferedImage tall = paint(windows.uninstalled(new File("\u901f\u901a \u0645\u0631\u062d\u0628\u0627 \ud83d\ude00 "
            + "a name that is much too long for one line of this window, also in the smallest font")));
        assertEquals(460, normal.getWidth());
        assertEquals(460, tall.getWidth());
        assertTrue(tall.getHeight() > normal.getHeight());
        assertEquals(0x151619, normal.getRGB(2, 2) & 0xffffff);
    }

    private static BufferedImage paint(InstallerDialog dialog) {
        InstallerDialog.Content content = dialog.new Content(1);
        Dimension size = content.getPreferredSize();
        content.setSize(size);
        BufferedImage image = new BufferedImage(size.width, size.height, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        content.paint(g);
        g.dispose();
        return image;
    }
}
