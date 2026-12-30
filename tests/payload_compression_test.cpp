// Unpacks what exe/compress-payload.ps1 made of a DLL, and refuses damaged files.
#include "../common/payload_compression.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>

namespace fs = std::filesystem;

static void require(bool condition, const char *message) {
    if (!condition) {
        std::cerr << "FAILED: " << message << '\n';
        std::exit(1);
    }
}

static std::vector<uint8_t> read(const fs::path &path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), {}};
}

int wmain(int argc, wchar_t **argv) {
    require(argc == 2, "needs the path of compress-payload.ps1");
    wchar_t system[MAX_PATH];
    GetSystemDirectoryW(system, MAX_PATH);
    const fs::path source = fs::path(system) / L"shell32.dll", folder = fs::temp_directory_path() / (L"easyinject payload \u00e9 " + std::to_wstring(GetCurrentProcessId()));
    const fs::path packedPath = folder / L"new folder" / L"shell32.dll.lzms";
    const std::wstring command = L"powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + std::wstring(argv[1]) + L"\" -Source \"" +
                                 source.wstring() + L"\" -Destination \"" + packedPath.wstring() + L"\"";
    const int exitCode = _wsystem(command.c_str());
    const auto original = read(source), packed = read(packedPath);
    std::error_code error;
    fs::remove_all(folder, error);
    require(exitCode == 0, "the script ends without an error");
    require(packed.size() > PayloadCompression::HEADER_SIZE && packed.size() < original.size() * 3 / 4, "the file is smaller");

    std::vector<uint8_t> out;
    require(!PayloadCompression::isCompressed(original.data(), original.size()), "a DLL is not taken for a compressed file");
    require(PayloadCompression::isCompressed(packed.data(), packed.size()), "the compressed file is known");
    require(PayloadCompression::decompress(packed.data(), packed.size(), out) && out == original, "the DLL is the same again");

    require(!PayloadCompression::decompress(original.data(), original.size(), out) && out.empty(), "a file without the marker is refused");
    require(!PayloadCompression::decompress(packed.data(), packed.size() / 2, out) && out.empty(), "half of a file is refused");
    require(!PayloadCompression::decompress(packed.data(), PayloadCompression::HEADER_SIZE, out) && out.empty(), "a file without data is refused");
    for (const uint64_t size : {uint64_t{0}, static_cast<uint64_t>(original.size() - 1), static_cast<uint64_t>(original.size() + 1), ~uint64_t{0}}) {
        auto wrong = packed;
        std::memcpy(wrong.data() + sizeof(PayloadCompression::MARKER), &size, sizeof(size));
        require(!PayloadCompression::decompress(wrong.data(), wrong.size(), out) && out.empty(), "a wrong size is refused");
    }
    std::cout << "payload_compression passed: " << original.size() << " -> " << packed.size() << " bytes\n";
    return 0;
}
