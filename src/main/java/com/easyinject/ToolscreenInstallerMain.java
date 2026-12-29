package com.easyinject;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Properties;
import java.util.regex.Pattern;

public final class ToolscreenInstallerMain {

    private static final String TARGET_FILE_NAME = "Toolscreen.jar";
    private static final String DEFAULT_RELEASES_URL = "https://github.com/jojoe77777/Toolscreen/releases";
    private static final String DEFAULT_API_URL = "https://api.github.com/repos/jojoe77777/Toolscreen/releases/latest";
    private static final String DEFAULT_ASSET_REGEX = ".*\\.jar$";

    private ToolscreenInstallerMain() {
    }

    public static void main(String[] args) {
        Properties props = loadBrandingProperties();
        InstallerWindows windows = new InstallerWindows(props.getProperty("brand.name", "Toolscreen"),
            props.getProperty("brand.version", ""));
        int exitCode = 0;
        try {
            windows.downloaded(runInstaller(props, windows)).show();
        } catch (Throwable t) {
            exitCode = 1;
            windows.downloadFailed(InstallerWindows.reason(t)).show();
        }
        System.exit(exitCode);
    }

    /** Returns the downloaded file. */
    private static File runInstaller(Properties props, InstallerWindows windows) throws IOException {
        String releasesUrl = trimToNull(props.getProperty("update.releasesUrl"));
        if (releasesUrl == null) {
            releasesUrl = DEFAULT_RELEASES_URL;
        }

        String apiUrl = trimToNull(props.getProperty("update.latestReleaseApiUrl"));
        if (apiUrl == null) {
            apiUrl = deriveLatestReleaseApiUrl(releasesUrl);
        }
        if (apiUrl == null) {
            apiUrl = DEFAULT_API_URL;
        }

        String assetRegex = trimToNull(props.getProperty("installer.jarAssetNameRegex"));
        if (assetRegex == null) {
            assetRegex = trimToNull(props.getProperty("update.assetNameRegex"));
        }
        if (assetRegex == null || assetRegex.toLowerCase().contains(".exe")) {
            assetRegex = DEFAULT_ASSET_REGEX;
        }

        LatestRelease latest = fetchLatestRelease(apiUrl);
        if (latest == null || latest.tagName == null || latest.tagName.trim().isEmpty()) {
            throw new IOException("Latest release information was not available from GitHub.");
        }

        String canonicalCompatibilityAsset = BuildVariant.canonicalJarAssetName(props, normalizeVersion(latest.tagName));
        Asset asset = chooseAsset(latest.assetsJson, canonicalCompatibilityAsset, assetRegex, TARGET_FILE_NAME);
        if (asset == null || asset.browserDownloadUrl == null || asset.browserDownloadUrl.trim().isEmpty()) {
            throw new IOException("No downloadable .jar asset was found in the latest release.");
        }

        File installDir = resolveInstallDirectory();
        if (installDir == null) {
            throw new IOException("Could not determine where to save Toolscreen.jar.");
        }
        if (!installDir.isDirectory() && !installDir.mkdirs()) {
            throw new IOException("Could not create install directory: " + installDir.getAbsolutePath());
        }

        File tempFile = new File(installDir, TARGET_FILE_NAME + ".download");
        File outFile = new File(installDir, TARGET_FILE_NAME);

        try {
            downloadWithProgress(windows.downloadingInstaller(outFile), asset, tempFile, outFile);
        } catch (IOException e) {
            //noinspection ResultOfMethodCallIgnored
            tempFile.delete();
            throw e;
        }
        return outFile;
    }

    private static Properties loadBrandingProperties() {
        Properties props = new Properties();
        InputStream is = null;
        try {
            is = ToolscreenInstallerMain.class.getResourceAsStream("/branding.properties");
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

    private static String trimToNull(String s) {
        if (s == null) {
            return null;
        }
        String t = s.trim();
        return t.isEmpty() ? null : t;
    }

    private static String deriveLatestReleaseApiUrl(String releasesUrl) {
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
            String[] parts = path.split("/");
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

    private static String normalizeVersion(String version) {
        if (version == null) return "";
        String normalized = version.trim();
        if (normalized.startsWith("v") || normalized.startsWith("V")) {
            normalized = normalized.substring(1);
        }
        return normalized;
    }

    private static LatestRelease fetchLatestRelease(String apiUrl) throws IOException {
        HttpURLConnection conn = openHttp(new URL(apiUrl));
        conn.setRequestMethod("GET");
        conn.setRequestProperty("Accept", "application/vnd.github+json");
        conn.setRequestProperty("User-Agent", "Toolscreen-Downloader");
        conn.setConnectTimeout(10_000);
        conn.setReadTimeout(15_000);

        int code = conn.getResponseCode();
        InputStream in = (code >= 200 && code < 300) ? conn.getInputStream() : conn.getErrorStream();
        if (in == null) {
            throw new IOException("GitHub API returned HTTP " + code);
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

        JsonElement el = JsonParser.parseString(json);
        if (!el.isJsonObject()) {
            throw new IOException("Unexpected response from GitHub releases API.");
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

    static Asset chooseAsset(JsonArray assetsJson, String canonicalAssetName, String assetNameRegex, String targetFileName) {
        if (assetsJson == null || assetsJson.size() == 0) {
            return null;
        }

        if (canonicalAssetName != null) {
            for (JsonElement element : assetsJson) {
                Asset exact = assetFromJson(element);
                if (exact != null && exact.name != null && exact.name.equalsIgnoreCase(canonicalAssetName)) {
                    return exact;
                }
            }
        }

        Pattern pattern = null;
        try {
            if (assetNameRegex != null && !assetNameRegex.trim().isEmpty()) {
                pattern = Pattern.compile(assetNameRegex, Pattern.CASE_INSENSITIVE);
            }
        } catch (Throwable ignored) {
            pattern = null;
        }

        if (pattern != null) {
            for (JsonElement e : assetsJson) {
                Asset asset = assetFromJson(e);
                if (asset != null && asset.name != null && pattern.matcher(asset.name).matches()) {
                    return asset;
                }
            }
        }

        if (targetFileName != null) {
            for (JsonElement e : assetsJson) {
                Asset asset = assetFromJson(e);
                if (asset != null && asset.name != null && asset.name.equalsIgnoreCase(targetFileName)) {
                    return asset;
                }
            }
        }

        for (JsonElement e : assetsJson) {
            Asset asset = assetFromJson(e);
            if (asset != null && asset.name != null && asset.name.toLowerCase().endsWith(".jar")) {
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

    private static File resolveInstallDirectory() {
        try {
            URL location = ToolscreenInstallerMain.class.getProtectionDomain().getCodeSource().getLocation();
            if (location != null) {
                File self = new File(location.toURI());
                File parent = self.isFile() ? self.getParentFile() : self;
                if (parent != null) {
                    return parent;
                }
            }
        } catch (Throwable ignored) {
            // ignore
        }
        try {
            return new File(".").getCanonicalFile();
        } catch (IOException ignored) {
            return new File(".").getAbsoluteFile();
        }
    }

    private static void downloadWithProgress(InstallerDialog window, Asset asset, File tempFile, File outFile) throws IOException {
        window.open();
        try {
            downloadToFile(asset.browserDownloadUrl, tempFile, (bytesRead, contentLength) -> {
                long total = contentLength > 0 ? contentLength : asset.size;
                window.setProgress(total > 0 ? (double) bytesRead / total : 0, null);
            });
            DownloadCheck.requireValidJar(tempFile, asset.size, asset.digest);
            moveIntoPlace(tempFile.toPath(), outFile.toPath());
        } finally {
            window.close();
        }
    }

    /** Only an atomic move keeps the installed JAR when the move fails: the other kind deletes it first. */
    static void moveIntoPlace(Path source, Path target) throws IOException {
        for (int attempt = 0; ; attempt++) {
            try {
                Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                return;
            } catch (IOException e) {
                // Virus scanners can hold a new file open for a moment.
                if (attempt < 20) {
                    try {
                        Thread.sleep(250);
                        continue;
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    }
                }
                if (!Files.exists(target)) throw e;
                // A watcher left from a cancelled launch keeps the old JAR open until the launcher closes.
                throw new IOException(TARGET_FILE_NAME + " could not be replaced. Close the game and your launcher, "
                    + "wait a few seconds, then run this downloader again.", e);
            }
        }
    }

    private interface ProgressCallback {
        void onProgress(long bytesRead, long totalBytes);
    }

    private static void downloadToFile(String urlStr, File outFile, ProgressCallback cb) throws IOException {
        URL url = new URL(urlStr);
        HttpURLConnection conn = openHttp(url);
        conn.setInstanceFollowRedirects(true);
        conn.setRequestProperty("User-Agent", "Toolscreen-Downloader");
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
        OutputStream out = null;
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
}
