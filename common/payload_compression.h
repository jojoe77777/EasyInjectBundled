#pragma once
// The DLLs in the native installer are compressed by exe/compress-payload.ps1: MARKER, the size of the DLL in 8 bytes, and what the
// Compression API of Windows 8 and later made of it.
#include <windows.h>
#include <compressapi.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

namespace PayloadCompression {
constexpr char MARKER[8] = {'E', 'I', '-', 'L', 'Z', 'M', 'S', '1'};
constexpr size_t HEADER_SIZE = sizeof(MARKER) + sizeof(uint64_t);
constexpr uint64_t LARGEST_SIZE = 256u << 20;

inline bool isCompressed(const uint8_t* data, size_t size) { return size > HEADER_SIZE && std::equal(MARKER, MARKER + sizeof(MARKER), data); }

inline bool decompress(const uint8_t* data, size_t size, std::vector<uint8_t>& out) {
    out.clear();
    uint64_t fullSize = 0;
    if (!isCompressed(data, size)) return false;
    std::memcpy(&fullSize, data + sizeof(MARKER), sizeof(fullSize));
    if (fullSize == 0 || fullSize > LARGEST_SIZE) return false;

    // Only from the system folder, never from the folder of the installer.
    const HMODULE cabinet = LoadLibraryExW(L"cabinet.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!cabinet) return false;
    const auto create = reinterpret_cast<decltype(&CreateDecompressor)>(GetProcAddress(cabinet, "CreateDecompressor"));
    const auto run = reinterpret_cast<decltype(&Decompress)>(GetProcAddress(cabinet, "Decompress"));
    const auto close = reinterpret_cast<decltype(&CloseDecompressor)>(GetProcAddress(cabinet, "CloseDecompressor"));
    DECOMPRESSOR_HANDLE handle = nullptr;
    bool ok = create && run && close && create(COMPRESS_ALGORITHM_LZMS, nullptr, &handle);
    if (ok) {
        SIZE_T written = 0;
        out.resize(static_cast<size_t>(fullSize));
        ok = run(handle, data + HEADER_SIZE, size - HEADER_SIZE, out.data(), out.size(), &written) && written == out.size();
        close(handle);
    }
    FreeLibrary(cabinet);
    if (!ok) out.clear();
    return ok;
}
}
