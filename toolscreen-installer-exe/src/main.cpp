#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <functional>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

#include "generated_config.h"
#include "../../common/installer_texts.h"
#include "../../common/installer_window.h"
#include "../../common/update_install.h"

namespace fs = std::filesystem;

#pragma comment(lib, "winhttp.lib")

static const wchar_t* kTargetFileName = L"Toolscreen.exe";
static const wchar_t* kFallbackApiUrl = L"https://api.github.com/repos/jojoe77777/Toolscreen/releases/latest";
static const char* kDefaultExeRegex = ".*\\.exe$";

struct HttpResponse {
    int statusCode = 0;
    std::string body;
    std::wstring errorMessage;
    bool success = false;
};

struct Asset {
    std::string name;
    std::string downloadUrl;
    long long size = -1;
};

static std::wstring toWide(const std::string& value) {
    if (value.empty()) {
        return {};
    }
    int length = MultiByteToWideChar(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), nullptr, 0);
    if (length <= 0) {
        return {};
    }
    std::wstring result(length, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), &result[0], length);
    return result;
}

static std::string toUtf8(const std::wstring& value) {
    if (value.empty()) {
        return {};
    }
    int length = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (length <= 0) {
        return {};
    }
    std::string result(length, '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.c_str(), static_cast<int>(value.size()), &result[0], length, nullptr, nullptr);
    return result;
}

static std::string trim(const std::string& value) {
    size_t start = value.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) {
        return {};
    }
    size_t end = value.find_last_not_of(" \t\r\n");
    return value.substr(start, end - start + 1);
}

static std::wstring trimWide(const std::wstring& value) {
    size_t start = value.find_first_not_of(L" \t\r\n");
    if (start == std::wstring::npos) {
        return {};
    }
    size_t end = value.find_last_not_of(L" \t\r\n");
    return value.substr(start, end - start + 1);
}

static bool endsWithInsensitive(const std::string& value, const std::string& suffix) {
    if (value.size() < suffix.size()) {
        return false;
    }
    for (size_t i = 0; i < suffix.size(); ++i) {
        char a = static_cast<char>(tolower(static_cast<unsigned char>(value[value.size() - suffix.size() + i])));
        char b = static_cast<char>(tolower(static_cast<unsigned char>(suffix[i])));
        if (a != b) {
            return false;
        }
    }
    return true;
}

static fs::path getExePath() {
    wchar_t buffer[32768];
    DWORD length = GetModuleFileNameW(nullptr, buffer, 32768);
    if (length == 0 || length >= 32768) {
        return {};
    }
    return fs::path(buffer);
}

static fs::path getExeDir() {
    fs::path exePath = getExePath();
    return exePath.empty() ? fs::current_path() : exePath.parent_path();
}

static std::wstring deriveLatestReleaseApiUrl(const std::wstring& releasesUrl) {
    std::wstring trimmed = trimWide(releasesUrl);
    if (trimmed.empty()) {
        return {};
    }

    std::string url = toUtf8(trimmed);
    size_t hostPos = url.find("github.com/");
    if (hostPos == std::string::npos) {
        return {};
    }

    std::string path = url.substr(hostPos + 11);
    std::vector<std::string> segments;
    std::istringstream input(path);
    std::string segment;
    while (std::getline(input, segment, '/')) {
        if (!segment.empty()) {
            segments.push_back(segment);
        }
    }
    if (segments.size() < 2) {
        return {};
    }

    return toWide("https://api.github.com/repos/" + segments[0] + "/" + segments[1] + "/releases/latest");
}

namespace Json {

static std::string getString(const std::string& json, const std::string& key) {
    std::string search = "\"" + key + "\"";
    size_t pos = json.find(search);
    if (pos == std::string::npos) {
        return {};
    }
    pos += search.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == ':' || json[pos] == '\n' || json[pos] == '\r')) {
        ++pos;
    }
    if (pos >= json.size() || json[pos] != '"') {
        return {};
    }

    ++pos;
    std::string result;
    bool escaped = false;
    while (pos < json.size()) {
        char c = json[pos++];
        if (escaped) {
            result.push_back(c);
            escaped = false;
            continue;
        }
        if (c == '\\') {
            escaped = true;
            continue;
        }
        if (c == '"') {
            break;
        }
        result.push_back(c);
    }
    return result;
}

static long long getNumber(const std::string& json, const std::string& key) {
    std::string search = "\"" + key + "\"";
    auto pos = json.find(search);
    if (pos == std::string::npos) return -1;
    pos += search.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == ':' || json[pos] == '\t'))
        pos++;
    std::string num;
    while (pos < json.size() && ((json[pos] >= '0' && json[pos] <= '9') || json[pos] == '-'))
        num += json[pos++];
    if (num.empty()) return -1;
    try { return std::stoll(num); } catch (...) { return -1; }
}

static std::vector<std::string> getAssetsArray(const std::string& json) {
    std::vector<std::string> assets;
    size_t pos = json.find("\"assets\"");
    if (pos == std::string::npos) {
        return assets;
    }
    pos = json.find('[', pos);
    if (pos == std::string::npos) {
        return assets;
    }
    ++pos;

    int depth = 0;
    bool inString = false;
    bool escaped = false;
    std::string current;
    while (pos < json.size()) {
        char c = json[pos++];
        if (inString) {
            current.push_back(c);
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                inString = false;
            }
            continue;
        }

        if (c == '"') {
            inString = true;
            if (depth > 0) {
                current.push_back(c);
            }
            continue;
        }
        if (c == '{') {
            if (depth == 0) {
                current.clear();
            }
            ++depth;
            current.push_back(c);
            continue;
        }
        if (c == '}') {
            if (depth > 0) {
                current.push_back(c);
                --depth;
                if (depth == 0) {
                    assets.push_back(current);
                    current.clear();
                }
            }
            continue;
        }
        if (c == ']' && depth == 0) {
            break;
        }
        if (depth > 0) {
            current.push_back(c);
        }
    }
    return assets;
}

} // namespace Json

namespace Http {

static HttpResponse get(const std::wstring& url) {
    HttpResponse response;
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    wchar_t hostName[256]{};
    wchar_t urlPath[4096]{};
    parts.lpszHostName = hostName;
    parts.dwHostNameLength = 256;
    parts.lpszUrlPath = urlPath;
    parts.dwUrlPathLength = 4096;

    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &parts)) {
        response.errorMessage = L"Failed to parse the GitHub API URL.";
        return response;
    }

    HINTERNET session = WinHttpOpen(L"Toolscreen-Downloader/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        response.errorMessage = L"Failed to initialize WinHTTP.";
        return response;
    }

    HINTERNET connection = WinHttpConnect(session, hostName, parts.nPort, 0);
    if (!connection) {
        response.errorMessage = L"Failed to connect to GitHub.";
        WinHttpCloseHandle(session);
        return response;
    }

    DWORD flags = (parts.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET request = WinHttpOpenRequest(connection, L"GET", urlPath, nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!request) {
        response.errorMessage = L"Failed to create the GitHub request.";
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return response;
    }

    WinHttpAddRequestHeaders(request, L"Accept: application/vnd.github+json\r\n", static_cast<DWORD>(-1), WINHTTP_ADDREQ_FLAG_ADD);

    bool sent = WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) != FALSE;
    bool received = sent && WinHttpReceiveResponse(request, nullptr) != FALSE;
    if (!received) {
        response.errorMessage = L"GitHub did not return a valid release response.";
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return response;
    }

    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);
    response.statusCode = static_cast<int>(statusCode);

    DWORD available = 0;
    DWORD read = 0;
    std::string body;
    while (WinHttpQueryDataAvailable(request, &available) && available > 0) {
        std::vector<char> buffer(available);
        if (!WinHttpReadData(request, buffer.data(), available, &read)) {
            break;
        }
        body.append(buffer.data(), read);
    }

    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);

    response.body = body;
    response.success = (statusCode >= 200 && statusCode < 300);
    if (!response.success && response.errorMessage.empty()) {
        std::wstringstream ss;
        ss << L"GitHub API returned HTTP " << statusCode << L".";
        response.errorMessage = ss.str();
    }
    return response;
}

static bool downloadToFile(
    const std::wstring& url,
    const fs::path& outFile,
    const InstallerWindow::Report& progress,
    std::wstring& errorMessage
) {
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    wchar_t hostName[256]{};
    wchar_t urlPath[4096]{};
    parts.lpszHostName = hostName;
    parts.dwHostNameLength = 256;
    parts.lpszUrlPath = urlPath;
    parts.dwUrlPathLength = 4096;

    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &parts)) {
        errorMessage = L"Failed to parse the download URL.";
        return false;
    }

    HINTERNET session = WinHttpOpen(L"Toolscreen-Downloader/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        errorMessage = L"Failed to initialize WinHTTP.";
        return false;
    }

    HINTERNET connection = WinHttpConnect(session, hostName, parts.nPort, 0);
    if (!connection) {
        errorMessage = L"Failed to connect to the release asset.";
        WinHttpCloseHandle(session);
        return false;
    }

    DWORD flags = (parts.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET request = WinHttpOpenRequest(connection, L"GET", urlPath, nullptr,
        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!request) {
        errorMessage = L"Failed to create the download request.";
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return false;
    }

    WinHttpAddRequestHeaders(request, L"Accept: application/octet-stream\r\n", static_cast<DWORD>(-1), WINHTTP_ADDREQ_FLAG_ADD);
    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    WinHttpSetOption(request, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy));

    bool sent = WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) != FALSE;
    bool received = sent && WinHttpReceiveResponse(request, nullptr) != FALSE;
    if (!received) {
        errorMessage = L"GitHub did not return the release asset.";
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return false;
    }

    DWORD statusCode = 0;
    DWORD statusSize = sizeof(statusCode);
    WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX, &statusCode, &statusSize, WINHTTP_NO_HEADER_INDEX);
    if (statusCode < 200 || statusCode >= 300) {
        std::wstringstream ss;
        ss << L"GitHub asset download returned HTTP " << statusCode << L".";
        errorMessage = ss.str();
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return false;
    }

    wchar_t contentLengthBuffer[64]{};
    DWORD contentLengthSize = sizeof(contentLengthBuffer);
    unsigned long long totalBytes = 0;
    if (WinHttpQueryHeaders(request, WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_HEADER_NAME_BY_INDEX,
        contentLengthBuffer, &contentLengthSize, WINHTTP_NO_HEADER_INDEX)) {
        try {
            totalBytes = std::stoull(contentLengthBuffer);
        } catch (...) {
            totalBytes = 0;
        }
    }

    fs::create_directories(outFile.parent_path());
    std::ofstream output(outFile, std::ios::binary | std::ios::trunc);
    if (!output.is_open()) {
        errorMessage = L"Could not create the output file next to the downloader.";
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connection);
        WinHttpCloseHandle(session);
        return false;
    }

    unsigned long long totalRead = 0;
    DWORD available = 0;
    DWORD read = 0;
    while (WinHttpQueryDataAvailable(request, &available) && available > 0) {
        std::vector<char> buffer(available);
        if (!WinHttpReadData(request, buffer.data(), available, &read)) {
            errorMessage = L"Reading the release asset failed partway through the download.";
            output.close();
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connection);
            WinHttpCloseHandle(session);
            return false;
        }

        output.write(buffer.data(), read);
        if (!output.good()) {
            errorMessage = L"Writing to Toolscreen.exe failed.";
            output.close();
            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connection);
            WinHttpCloseHandle(session);
            return false;
        }

        totalRead += read;
        progress(totalRead, totalBytes);
    }

    output.close();
    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connection);
    WinHttpCloseHandle(session);
    // A dropped connection ends the loop like a finished download does.
    if (output.fail() || (totalBytes > 0 && totalRead != totalBytes)) {
        errorMessage = L"The download was cut off. Please try again.";
        return false;
    }
    return true;
}

} // namespace Http

static Asset chooseAsset(const std::vector<std::string>& assets, const std::string& canonicalName, const std::string& targetName) {
    std::regex exeRegex(kDefaultExeRegex, std::regex::icase);

    for (const std::string& assetJson : assets) {
        std::string name = Json::getString(assetJson, "name");
        if (!name.empty() && _stricmp(name.c_str(), canonicalName.c_str()) == 0) {
            return {name, Json::getString(assetJson, "browser_download_url"), Json::getNumber(assetJson, "size")};
        }
    }

    for (const std::string& assetJson : assets) {
        std::string name = Json::getString(assetJson, "name");
        if (!name.empty() && _stricmp(name.c_str(), targetName.c_str()) == 0) {
            return {name, Json::getString(assetJson, "browser_download_url"), Json::getNumber(assetJson, "size")};
        }
    }

    for (const std::string& assetJson : assets) {
        std::string name = Json::getString(assetJson, "name");
        if (!name.empty() && std::regex_match(name, exeRegex)) {
            return {name, Json::getString(assetJson, "browser_download_url"), Json::getNumber(assetJson, "size")};
        }
    }

    for (const std::string& assetJson : assets) {
        std::string name = Json::getString(assetJson, "name");
        if (endsWithInsensitive(name, ".exe")) {
            return {name, Json::getString(assetJson, "browser_download_url"), Json::getNumber(assetJson, "size")};
        }
    }

    return {};
}

static bool moveIntoPlace(const fs::path& sourceFile, const fs::path& targetFile, std::wstring& errorMessage) {
    if (MoveFileExW(sourceFile.c_str(), targetFile.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        return true;
    }
    try {
        // A watcher left from a cancelled launch can still run from the old EXE.
        UpdateInstall::replaceExe(sourceFile, targetFile);
        DeleteFileW(sourceFile.c_str());
        return true;
    } catch (const std::exception&) {
    }
    errorMessage = L"The download completed, but Toolscreen.exe could not be written in the downloader folder.";
    return false;
}

// Returns what went wrong, or nothing.
static std::wstring downloadToolscreen(const fs::path& targetFile, const InstallerWindow::Report& progress) {
    std::wstring apiUrl = toWide(TOOLSCREEN_INSTALLER_API_URL);
    if (trimWide(apiUrl).empty()) {
        apiUrl = deriveLatestReleaseApiUrl(toWide(TOOLSCREEN_INSTALLER_RELEASES_URL));
    }
    if (trimWide(apiUrl).empty()) {
        apiUrl = kFallbackApiUrl;
    }

    HttpResponse response = Http::get(apiUrl);
    if (!response.success || response.body.empty()) {
        return response.errorMessage.empty() ? L"Could not fetch the latest Toolscreen release." : response.errorMessage;
    }

    std::string tagName = Json::getString(response.body, "tag_name");
    std::vector<std::string> assets = Json::getAssetsArray(response.body);
    std::string releaseVersion = tagName;
    if (!releaseVersion.empty() && (releaseVersion[0] == 'v' || releaseVersion[0] == 'V')) releaseVersion.erase(0, 1);
    std::string canonicalName = std::string(TOOLSCREEN_INSTALLER_BRAND_NAME) + "-" + releaseVersion + "-double-click-me.exe";
    Asset asset = chooseAsset(assets, canonicalName, "Toolscreen.exe");
    if (asset.name.empty() || asset.downloadUrl.empty()) {
        return L"The latest GitHub release did not contain a downloadable Toolscreen EXE asset.";
    }

    const fs::path tempFile = targetFile.parent_path() / L"Toolscreen.exe.download";
    const uint64_t assetSize = asset.size > 0 ? static_cast<uint64_t>(asset.size) : 0;

    std::wstring downloadError;
    bool downloadOk = Http::downloadToFile(
        toWide(asset.downloadUrl),
        tempFile,
        [&](uint64_t bytesRead, uint64_t totalBytes) { progress(bytesRead, totalBytes ? totalBytes : assetSize); },
        downloadError
    );

    if (!downloadOk || !fs::exists(tempFile) || fs::file_size(tempFile) == 0) {
        if (fs::exists(tempFile)) {
            std::error_code ignored;
            fs::remove(tempFile, ignored);
        }
        return downloadError.empty() ? L"The Toolscreen download failed." : downloadError;
    }

    // Without a Content-Length, a dropped connection looks like the end of the file.
    if (assetSize && fs::file_size(tempFile) != assetSize) {
        std::error_code ignored;
        fs::remove(tempFile, ignored);
        return L"The download was cut off. Please try again.";
    }

    std::wstring moveError;
    if (!moveIntoPlace(tempFile, targetFile, moveError)) {
        if (fs::exists(tempFile)) {
            std::error_code ignored;
            fs::remove(tempFile, ignored);
        }
        return moveError;
    }
    return {};
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    InstallerWindow::enableHighDpiAwareness();
    const InstallerTexts::Brand brand{toWide(TOOLSCREEN_INSTALLER_BRAND_NAME), toWide(TOOLSCREEN_INSTALLER_BRAND_VERSION)};
    const fs::path targetFile = getExeDir() / kTargetFileName;

    std::wstring error;
    try {
        InstallerWindow::showWhile(InstallerTexts::downloading(brand, targetFile),
                                   [&](const InstallerWindow::Report& progress) { error = downloadToolscreen(targetFile, progress); });
    } catch (const std::exception& e) {
        error = InstallerTexts::decode(e.what());
    }
    if (!error.empty()) {
        InstallerWindow::show(InstallerTexts::downloadFailed(brand, error));
        return 1;
    }
    InstallerWindow::show(InstallerTexts::downloaded(brand, targetFile));
    return 0;
}
