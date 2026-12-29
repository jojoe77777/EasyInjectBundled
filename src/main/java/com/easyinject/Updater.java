package com.easyinject;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.awt.GraphicsEnvironment;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Properties;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

/**
 * Optional self-updater, before the launch of the game.
 *
 * Design goals:
 * - Never block game launch unless the user explicitly confirms the update.
 * - No hardcoded repository URLs: all endpoints come from branding.properties.
 * - The old pre-launch command needs a Windows-friendly replace flow: the running JAR
 *   cannot overwrite itself, so we download into the persistent excluded dlls folder,
 *   check the file, and then spawn a detached script which replaces the JAR after this
 *   process exits, then spawns the watcher. If the JAR cannot be replaced, the next
 *   launch says so. The wrapper installs an update itself, see WrapperLaunch.
 */
public final class Updater {

    private Updater() {
    }

    /**
     * Simple logging callback used by the launcher to record update decisions.
     */
    public interface LogSink {
        void log(String msg);
    }

    private static void log(LogSink sink, String msg) {
        if (sink == null) {
            return;
        }
        try {
            sink.log(msg != null ? msg : "");
        } catch (Throwable ignored) {
            // ignore
        }
    }

    /**
     * The old pre-launch command: the update replaces the JAR in the instance folder.
     *
     * @return true if an update was accepted and we scheduled replacement + watcher spawn.
     */
    public static boolean maybeUpdateAndRescheduleWatcher(
        String projectName,
        String currentVersion,
        String currentJarPath,
        String javaExe,
        String workingDir,
        LogSink logSink
    ) {
        File jarFile = safeFile(currentJarPath);
        if (jarFile == null || !jarFile.isFile() || !jarFile.getName().toLowerCase().endsWith(".jar")) {
            log(logSink, "Skipped: current path is not a JAR");
            return false;
        }

        // Always target a stable filename in the same folder, so that the launcher
        // PreLaunchCommand can keep pointing to <brand>.jar forever.
        File targetJar = resolveStableTargetJar(projectName, jarFile);
        File downloadedJar = new File(Main.getPreferredPersistentDllDir(), "update-download.jar");
        if (!downloadUpdate(projectName, currentVersion, targetJar.getName(), downloadedJar, updateFailedMarker(targetJar), 0, logSink)) {
            return false;
        }

        try {
            scheduleReplaceAndWatcherSpawn(
                javaExe,
                workingDir,
                downloadedJar,
                targetJar
            );
            log(logSink, "Scheduled replace of: " + targetJar.getAbsolutePath());
            return true;
        } catch (Exception e) {
            log(logSink, "Failed to schedule update install: " + e.getClass().getSimpleName() + ": " + (e.getMessage() != null ? e.getMessage() : ""));
            new InstallerWindows(projectName, currentVersion).updateFailed(InstallerWindows.reason(e)).show();
            return false;
        }
    }

    // With a time limit, the question about the update leaves some of it for the download.
    private static final long QUESTION_LIMIT_MS = 60_000;

    /**
     * Looks for a newer version, asks, and downloads it to the given file.
     *
     * @param failedMarker exists if the last update did not work, or null
     * @param limitMs for all of it, or 0. After that, the windows close by themselves and the game starts.
     * @return true if the file is there, complete and checked.
     */
    static boolean downloadUpdate(
        String projectName,
        String currentVersion,
        String jarName,
        File downloadedJar,
        File failedMarker,
        long limitMs,
        LogSink logSink
    ) {
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(limitMs);
        if (isHeadless()) {
            log(logSink, "Skipped: headless environment");
            return false;
        }

        Properties props = loadBrandingProperties();
        String apiUrl = trimToNull(props.getProperty("update.latestReleaseApiUrl"));
        String releasesUrl = trimToNull(props.getProperty("update.releasesUrl"));
        String assetNameRegex = trimToNull(props.getProperty("update.assetNameRegex"));

        if (apiUrl == null) {
            apiUrl = deriveLatestReleaseApiUrl(releasesUrl);
        }
        if (apiUrl == null) {
            log(logSink, "Skipped: no update.latestReleaseApiUrl configured");
            return false;
        }

        log(logSink, "Checking latest release via: " + apiUrl);

        LatestRelease latest;
        try {
            latest = fetchLatestRelease(apiUrl, CHECK_LIMIT_MS);
        } catch (Exception e) {
            log(logSink, "Skipped: network/API error while checking latest release: " + e.getClass().getSimpleName() + ": " + (e.getMessage() != null ? e.getMessage() : ""));
            return false;
        }

        if (latest == null || latest.tagName == null || latest.tagName.trim().isEmpty()) {
            log(logSink, "Skipped: API returned no tag_name");
            return false;
        }

        String remoteVersion = normalizeVersion(latest.tagName);
        String localVersion = normalizeVersion(currentVersion);
        log(logSink, "Current=" + (localVersion.isEmpty() ? currentVersion : localVersion) + ", Latest=" + remoteVersion);
        boolean lastUpdateFailed = failedMarker != null && failedMarker.exists();
        if (lastUpdateFailed) {
            log(logSink, "The last update could not replace the JAR");
            //noinspection ResultOfMethodCallIgnored
            failedMarker.delete();
        }
        if (compareVersions(remoteVersion, localVersion) <= 0) {
            log(logSink, "No update available");
            return false; // up to date
        }

        log(logSink, "Update available");

        InstallerWindows windows = new InstallerWindows(projectName, localVersion.isEmpty() ? currentVersion : localVersion);
        InstallerDialog question = windows.update(remoteVersion, lastUpdateFailed, releasesUrl);
        if (limitMs > 0) question.closeAfter(Math.min(QUESTION_LIMIT_MS, remainingMs(end)));
        if (question.show() != InstallerDialog.Answer.OK) {
            log(logSink, "User declined update");
            return false;
        }

        String canonicalAssetName = BuildVariant.canonicalJarAssetName(props, remoteVersion);
        Asset asset = chooseAsset(latest.assetsJson, canonicalAssetName, assetNameRegex, jarName);
        String problem;
        if (asset == null || asset.browserDownloadUrl == null) {
            log(logSink, "Update found but no matching .jar asset was found");
            problem = "The release has no .jar file to download.";
        } else {
            log(logSink, "Selected asset: " + asset.name);
            try {
                downloadWithProgress(windows.downloading(remoteVersion, asset.size), asset, downloadedJar,
                    limitMs > 0 ? remainingMs(end) : 0);
                log(logSink, "Download complete: " + downloadedJar.getAbsolutePath());
                return true;
            } catch (TimeoutException e) {
                log(logSink, "The download took too long for this launcher. The next launch asks again.");
                return false;
            } catch (Exception e) {
                log(logSink, "Download failed: " + e);
                //noinspection ResultOfMethodCallIgnored
                downloadedJar.delete();
                String reason = InstallerWindows.reason(e);
                problem = reason.endsWith(".") ? reason : "The download failed (" + reason + ").";
            }
        }
        InstallerDialog failed = windows.updateFailed(problem);
        if (limitMs > 0) failed.closeAfter(remainingMs(end));
        failed.show();
        return false;
    }

    /** At least 1, because 0 means no limit. */
    private static long remainingMs(long end) {
        return Math.max(1, TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime()));
    }

    private static Properties loadBrandingProperties() {
        Properties props = new Properties();
        InputStream is = null;
        try {
            is = Updater.class.getResourceAsStream("/branding.properties");
            if (is != null) {
                props.load(is);
            }
        } catch (Throwable ignored) {
            // ignore
        } finally {
            if (is != null) {
                try {
                    is.close();
                } catch (Throwable ignored) {
                    // ignore
                }
            }
        }
        return props;
    }

    private static boolean isHeadless() {
        try {
            return GraphicsEnvironment.isHeadless();
        } catch (Throwable ignored) {
            return true;
        }
    }

    private static File safeFile(String path) {
        if (path == null) {
            return null;
        }
        String p = path.trim();
        if (p.isEmpty()) {
            return null;
        }
        try {
            return new File(p);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static File resolveStableTargetJar(String projectName, File currentJar) {
        if (currentJar == null) {
            return null;
        }

        File dir = null;
        try {
            dir = currentJar.getParentFile();
        } catch (Throwable ignored) {
            dir = null;
        }

        if (dir == null) {
            return currentJar;
        }

        String base = (projectName != null) ? projectName.trim() : "";
        if (base.isEmpty()) {
            base = "Toolscreen";
        }

        // Windows filename sanitize.
        base = base.replaceAll("[\\\\/:*\\\"<>|]", "_");

        return new File(dir, base + ".jar");
    }

    private static String trimToNull(String s) {
        if (s == null) {
            return null;
        }
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }

    private static String deriveLatestReleaseApiUrl(String releasesUrl) {
        // Accept forms like:
        // https://github.com/owner/repo/releases
        // https://github.com/owner/repo/releases/latest
        if (releasesUrl == null) {
            return null;
        }
        String u = releasesUrl.trim();
        if (u.isEmpty()) {
            return null;
        }
        try {
            URL url = new URL(u);
            String host = url.getHost();
            if (host == null || !host.toLowerCase().endsWith("github.com")) {
                return null;
            }
            String path = url.getPath();
            if (path == null) {
                return null;
            }
            // /owner/repo/releases...
            String[] parts = path.split("/");
            // parts[0] is "" due to leading slash
            if (parts.length < 4) {
                return null;
            }
            String owner = parts[1];
            String repo = parts[2];
            if (owner.isEmpty() || repo.isEmpty()) {
                return null;
            }
            return "https://api.github.com/repos/" + owner + "/" + repo + "/releases/latest";
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static final class LatestRelease {
        final String tagName;
        final JsonArray assetsJson;

        LatestRelease(String tagName, JsonArray assetsJson) {
            this.tagName = tagName;
            this.assetsJson = assetsJson;
        }
    }

    private static final class Asset {
        final String name;
        final String browserDownloadUrl;
        final long size;
        final String digest;

        Asset(String name, String browserDownloadUrl, long size, String digest) {
            this.name = name;
            this.browserDownloadUrl = browserDownloadUrl;
            this.size = size;
            this.digest = digest;
        }
    }

    // The game waits for this check. The timeouts of a connection apply to each address and each read, so a slow
    // network or server could hold it up for much longer than they say.
    private static final long CHECK_LIMIT_MS = 6000;

    static LatestRelease fetchLatestRelease(String apiUrl, long limitMs) throws Exception {
        try {
            return runWithin(limitMs, () -> fetchLatestRelease(apiUrl));
        } catch (TimeoutException e) {
            throw new IOException("no complete answer within " + limitMs / 1000 + " seconds");
        }
    }

    /** After the limit, the work goes on in a thread that ends with this process. */
    private static <T> T runWithin(long limitMs, Callable<T> work) throws Exception {
        FutureTask<T> task = new FutureTask<T>(work);
        Thread thread = new Thread(task, "EasyInject-update");
        thread.setDaemon(true);
        thread.start();
        try {
            return task.get(limitMs, TimeUnit.MILLISECONDS);
        } catch (ExecutionException e) {
            throw e.getCause() instanceof Exception ? (Exception) e.getCause() : e;
        }
    }

    private static LatestRelease fetchLatestRelease(String apiUrl) throws IOException {
        HttpURLConnection conn = openHttp(new URL(apiUrl));
        conn.setRequestMethod("GET");
        conn.setRequestProperty("Accept", "application/vnd.github+json");
        conn.setRequestProperty("User-Agent", "EasyInject-Updater");
        conn.setConnectTimeout(4_000);
        conn.setReadTimeout(5_000);

        int code = conn.getResponseCode();
        InputStream in = (code >= 200 && code < 300) ? conn.getInputStream() : conn.getErrorStream();
        if (in == null) {
            return null;
        }

        String json;
        try {
            json = readAllUtf8(in);
        } finally {
            try {
                in.close();
            } catch (Throwable ignored) {
                // ignore
            }
        }

        if (json == null || json.trim().isEmpty()) {
            return null;
        }

        JsonElement el = JsonParser.parseString(json);
        if (!el.isJsonObject()) {
            return null;
        }
        JsonObject obj = el.getAsJsonObject();
        String tag = optString(obj, "tag_name");
        JsonArray assets = null;
        JsonElement assetsEl = obj.get("assets");
        if (assetsEl != null && assetsEl.isJsonArray()) {
            assets = assetsEl.getAsJsonArray();
        }
        return new LatestRelease(tag, assets);
    }

    static Asset chooseAsset(JsonArray assetsJson, String canonicalAssetName, String assetNameRegex, String currentJarName) {
        if (assetsJson == null || assetsJson.size() == 0) {
            return null;
        }

        // Variant identity wins over release ordering and legacy broad regexes.
        Asset exact = findAssetByName(assetsJson, canonicalAssetName);
        if (exact != null) {
            return exact;
        }

        Pattern pat = null;
        try {
            if (assetNameRegex != null && !assetNameRegex.trim().isEmpty()) {
                pat = Pattern.compile(assetNameRegex, Pattern.CASE_INSENSITIVE);
            }
        } catch (Throwable ignored) {
            pat = null;
        }

        // First pass: regex match
        if (pat != null) {
            for (JsonElement e : assetsJson) {
                Asset a = assetFromJson(e);
                if (a != null && a.name != null && BuildVariant.acceptsJarAssetName(a.name) && pat.matcher(a.name).matches()) {
                    return a;
                }
            }
        }

        // Second pass: prefer same filename as current jar if present
        if (currentJarName != null) {
            String cur = currentJarName.trim();
            for (JsonElement e : assetsJson) {
                Asset a = assetFromJson(e);
                if (a != null && a.name != null && BuildVariant.acceptsJarAssetName(a.name) && a.name.equalsIgnoreCase(cur)) {
                    return a;
                }
            }
        }

        // Third pass: any .jar
        for (JsonElement e : assetsJson) {
            Asset a = assetFromJson(e);
            if (a != null && a.name != null && BuildVariant.acceptsJarAssetName(a.name)) {
                return a;
            }
        }

        return null;
    }

    static String chooseAssetNameForTest(String assetsJson, String canonicalAssetName, String assetNameRegex, String currentJarName) {
        JsonElement parsed = JsonParser.parseString(assetsJson);
        Asset selected = chooseAsset(parsed.getAsJsonArray(), canonicalAssetName, assetNameRegex, currentJarName);
        return selected != null ? selected.name : null;
    }

    private static Asset findAssetByName(JsonArray assetsJson, String name) {
        if (name == null || name.trim().isEmpty()) return null;
        for (JsonElement element : assetsJson) {
            Asset asset = assetFromJson(element);
            if (asset != null && asset.name != null && asset.name.equalsIgnoreCase(name.trim())) {
                return asset;
            }
        }
        return null;
    }

    private static Asset assetFromJson(JsonElement e) {
        if (e == null || !e.isJsonObject()) {
            return null;
        }
        JsonObject o = e.getAsJsonObject();
        String name = optString(o, "name");
        String url = optString(o, "browser_download_url");
        long size = optLong(o, "size");
        if (name == null || url == null) {
            return null;
        }
        return new Asset(name, url, size, optString(o, "digest"));
    }

    private static String optString(JsonObject obj, String key) {
        if (obj == null || key == null) {
            return null;
        }
        JsonElement el = obj.get(key);
        if (el == null || el.isJsonNull()) {
            return null;
        }
        try {
            String s = el.getAsString();
            return (s != null && !s.trim().isEmpty()) ? s : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static long optLong(JsonObject obj, String key) {
        if (obj == null || key == null) {
            return -1;
        }
        JsonElement el = obj.get(key);
        if (el == null || el.isJsonNull()) {
            return -1;
        }
        try {
            return el.getAsLong();
        } catch (Throwable ignored) {
            return -1;
        }
    }

    private static String normalizeVersion(String v) {
        if (v == null) {
            return "";
        }
        String t = v.trim();
        if (t.startsWith("v") || t.startsWith("V")) {
            t = t.substring(1);
        }
        return t.trim();
    }

    /**
     * Version compare intended for dotted numeric versions like 1.2.3.
     * Returns &gt;0 if a &gt; b.
     */
    private static int compareVersions(String a, String b) {
        if (a == null) {
            a = "";
        }
        if (b == null) {
            b = "";
        }
        String[] ap = a.trim().split("\\.");
        String[] bp = b.trim().split("\\.");
        int n = Math.max(ap.length, bp.length);
        for (int i = 0; i < n; i++) {
            int ai = (i < ap.length) ? parseIntOrZero(ap[i]) : 0;
            int bi = (i < bp.length) ? parseIntOrZero(bp[i]) : 0;
            if (ai != bi) {
                return ai - bi;
            }
        }
        // If numeric parts equal, do a stable string compare as tie-breaker.
        return a.compareToIgnoreCase(b);
    }

    private static int parseIntOrZero(String s) {
        if (s == null) {
            return 0;
        }
        String t = s.trim();
        if (t.isEmpty()) {
            return 0;
        }
        // Strip any suffix like "1-alpha" -> "1"
        int cut = -1;
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c < '0' || c > '9') {
                cut = i;
                break;
            }
        }
        if (cut > 0) {
            t = t.substring(0, cut);
        }
        try {
            return Integer.parseInt(t);
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private static void downloadWithProgress(InstallerDialog window, Asset asset, File outFile, long limitMs) throws Exception {
        window.open();
        try {
            Callable<Void> download = () -> {
                //noinspection ResultOfMethodCallIgnored
                outFile.getParentFile().mkdirs();
                downloadToFile(asset.browserDownloadUrl, outFile, (bytesRead, contentLength) -> {
                    long total = contentLength > 0 ? contentLength : asset.size;
                    window.setProgress(total > 0 ? (double) bytesRead / total : 0, InstallerWindows.amount(bytesRead, total));
                });
                DownloadCheck.requireValidJar(outFile, asset.size, asset.digest);
                return null;
            };
            if (limitMs > 0) runWithin(limitMs, download);
            else download.call();
        } finally {
            window.close();
        }
    }

    private interface ProgressCallback {
        void onProgress(long bytesRead, long totalBytes);
    }

    static void downloadToFile(String urlStr, File outFile, ProgressCallback cb) throws IOException {
        URL url = new URL(urlStr);
        HttpURLConnection conn = openHttp(url);
        conn.setInstanceFollowRedirects(true);
        conn.setRequestProperty("User-Agent", "EasyInject-Updater");
        conn.setRequestProperty("Accept", "application/octet-stream");
        conn.setConnectTimeout(10_000);
        conn.setReadTimeout(30_000);

        int code = conn.getResponseCode();
        if (code >= 300 && code < 400) {
            String loc = conn.getHeaderField("Location");
            if (loc != null && !loc.trim().isEmpty()) {
                downloadToFile(loc.trim(), outFile, cb);
                return;
            }
        }

        if (code < 200 || code >= 300) {
            InputStream err = conn.getErrorStream();
            String msg = "HTTP " + code;
            if (err != null) {
                try {
                    msg += ": " + readAllUtf8(err);
                } catch (Throwable ignored) {
                    // ignore
                } finally {
                    try {
                        err.close();
                    } catch (Throwable ignored) {
                        // ignore
                    }
                }
            }
            throw new IOException(msg);
        }

        long total = conn.getContentLengthLong();
        InputStream in = conn.getInputStream();
        FileOutputStream out = null;
        try {
            out = new FileOutputStream(outFile);
            byte[] buf = new byte[64 * 1024];
            long read = 0;
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
                read += n;
                if (cb != null) {
                    cb.onProgress(read, total);
                }
            }
            DownloadCheck.requireSize(read, total);
        } finally {
            try {
                in.close();
            } catch (Throwable ignored) {
                // ignore
            }
            if (out != null) {
                try {
                    out.close();
                } catch (Throwable ignored) {
                    // ignore
                }
            }
        }
    }

    private static HttpURLConnection openHttp(URL url) throws IOException {
        return (HttpURLConnection) url.openConnection();
    }

    private static String readAllUtf8(InputStream in) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) >= 0) {
            baos.write(buf, 0, n);
        }
        return new String(baos.toByteArray(), StandardCharsets.UTF_8);
    }

    // Holds the update script's input pipe open until this process exits.
    private static Process updateScript;

    /**
     * Copy the new JAR next to the target, then start a script that swaps them once this JVM has exited.
     * Throws if the target folder cannot be written, so that is known before the launch is stopped.
     */
    static Process scheduleReplaceAndWatcherSpawn(
        String javaExe,
        String workingDir,
        File downloadedJar,
        File targetJar
    ) throws IOException {
        Path target = targetJar.toPath().toAbsolutePath();
        if (Files.isSymbolicLink(target)) {
            target = target.toRealPath();
        }
        if (Files.exists(target) && !Files.isWritable(target)) {
            throw new IOException(target + " is write-protected.");
        }

        String javaPath = (javaExe == null || javaExe.trim().isEmpty()) ? "javaw.exe" : javaExe.trim();
        String wd = (workingDir == null || workingDir.trim().isEmpty()) ? new File(".").getAbsolutePath() : workingDir.trim();
        File script = new File(downloadedJar.getAbsoluteFile().getParentFile(), "apply-update-" + System.currentTimeMillis() + ".cmd");

        Path newJar;
        try {
            newJar = Files.createTempFile(target.getParent(), "update-", ".tmp");
        } catch (IOException e) {
            throw new IOException("Cannot write to " + target.getParent(), e);
        }
        try {
            Files.copy(downloadedJar.toPath(), newJar, StandardCopyOption.REPLACE_EXISTING);
            writeTextFile(script, UPDATE_SCRIPT);

            // Paths go through the environment: in the script text, cmd would misread %, ! and non-ASCII characters.
            ProcessBuilder pb = new ProcessBuilder("cmd.exe", "/D", "/V:OFF", "/S", "/C", "\"\"%EASYINJECT_SCRIPT%\"\"");
            pb.environment().put("EASYINJECT_SCRIPT", script.getPath());
            pb.environment().put("EASYINJECT_NEW_JAR", newJar.toString());
            pb.environment().put("EASYINJECT_REPLACE", target.toString());
            pb.environment().put("EASYINJECT_FAILED", updateFailedMarker(targetJar).getAbsolutePath());
            pb.environment().put("EASYINJECT_JAR", Main.jarArgument(targetJar.getAbsolutePath(), wd));
            pb.environment().put("EASYINJECT_JAVA", javaPath);
            pb.directory(new File(wd));
            pb.redirectErrorStream(true);
            pb.redirectOutput(new File("NUL"));
            updateScript = pb.start();
        } catch (IOException | RuntimeException e) {
            Files.deleteIfExists(newJar);
            Files.deleteIfExists(script.toPath());
            throw e;
        }
        //noinspection ResultOfMethodCallIgnored
        downloadedJar.delete();
        return updateScript;
    }

    /** The update script creates this file when it could not replace the JAR. */
    static File updateFailedMarker(File targetJar) {
        return new File(targetJar.getAbsolutePath() + ".update-failed");
    }

    // Must stay ASCII. Moving the finished copy over the JAR swaps it in one step, and fails while any JVM has
    // the JAR open. ping is the delay because timeout refuses to run without a console.
    // The watcher starts only if one of the first two attempts worked. Later the user may have started the game
    // again with the old JAR, and a second watcher would inject it twice.
    private static final String UPDATE_SCRIPT = String.join("\r\n",
        "@echo off",
        "setlocal enableextensions disabledelayedexpansion",
        "rem Input is a pipe from the JVM that wrote this script. This line waits until that JVM has exited.",
        "set /p EASYINJECT_WAIT=",
        "set /a tries=0",
        ":retry",
        "move /Y \"%EASYINJECT_NEW_JAR%\" \"%EASYINJECT_REPLACE%\" >nul 2>nul",
        "if not errorlevel 1 goto ok",
        "set /a tries+=1",
        "if %tries% GEQ 30 goto fail",
        "\"%SystemRoot%\\System32\\ping.exe\" -n 2 127.0.0.1 >nul 2>nul",
        "goto retry",
        ":ok",
        "del /f /q \"%EASYINJECT_FAILED%\" >nul 2>nul",
        "if %tries% GEQ 2 goto end",
        "start \"\" /B \"%EASYINJECT_JAVA%\" -jar \"%EASYINJECT_JAR%\" --watcher",
        "goto end",
        ":fail",
        "del /f /q \"%EASYINJECT_NEW_JAR%\" >nul 2>nul",
        "echo The update could not replace this JAR.>\"%EASYINJECT_FAILED%\"",
        ":end",
        "del /f /q \"%~f0\" >nul 2>nul",
        "");

    private static void writeTextFile(File f, String text) throws IOException {
        OutputStream out = new FileOutputStream(f);
        try {
            out.write(text.getBytes(StandardCharsets.UTF_8));
        } finally {
            try {
                out.close();
            } catch (Throwable ignored) {
                // ignore
            }
        }
    }
}
