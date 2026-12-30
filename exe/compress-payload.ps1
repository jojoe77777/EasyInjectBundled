# Compresses a DLL for the native installer. common/payload_compression.h describes the format and unpacks it.
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$Destination
)
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class Lzms
{
    const uint Algorithm = 5, BlockSize = 1; // COMPRESS_ALGORITHM_LZMS, COMPRESS_INFORMATION_CLASS_BLOCK_SIZE
    [DllImport("cabinet.dll", SetLastError = true)] static extern bool CreateCompressor(uint algorithm, IntPtr routines, out IntPtr handle);
    [DllImport("cabinet.dll", SetLastError = true)] static extern bool SetCompressorInformation(IntPtr handle, uint kind, ref uint value, UIntPtr size);
    [DllImport("cabinet.dll", SetLastError = true)] static extern bool Compress(IntPtr handle, byte[] data, UIntPtr size, byte[] result, UIntPtr resultSize, out UIntPtr used);
    [DllImport("cabinet.dll")] static extern bool CloseCompressor(IntPtr handle);
    [DllImport("cabinet.dll", SetLastError = true)] static extern bool CreateDecompressor(uint algorithm, IntPtr routines, out IntPtr handle);
    [DllImport("cabinet.dll", SetLastError = true)] static extern bool Decompress(IntPtr handle, byte[] data, UIntPtr size, byte[] result, UIntPtr resultSize, out UIntPtr used);
    [DllImport("cabinet.dll")] static extern bool CloseDecompressor(IntPtr handle);

    static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    static UIntPtr Size(byte[] data) { return (UIntPtr)(uint)data.Length; }

    public static byte[] Pack(byte[] data)
    {
        IntPtr handle;
        UIntPtr used;
        byte[] result = new byte[data.Length + 65536];
        uint block = 32u << 20; // One block for the whole DLL
        Check(CreateCompressor(Algorithm, IntPtr.Zero, out handle));
        try {
            Check(SetCompressorInformation(handle, BlockSize, ref block, (UIntPtr)4));
            Check(Compress(handle, data, Size(data), result, Size(result), out used));
        } finally { CloseCompressor(handle); }
        Array.Resize(ref result, (int)used);
        return result;
    }

    public static byte[] Unpack(byte[] data, int size)
    {
        IntPtr handle;
        UIntPtr used;
        byte[] result = new byte[size];
        Check(CreateDecompressor(Algorithm, IntPtr.Zero, out handle));
        try { Check(Decompress(handle, data, Size(data), result, Size(result), out used)); } finally { CloseDecompressor(handle); }
        if ((int)used != size) throw new InvalidOperationException("Unexpected size");
        return result;
    }
}
'@

$data = [IO.File]::ReadAllBytes($Source)
$packed = [Lzms]::Pack($data)
if ([Convert]::ToBase64String([Lzms]::Unpack($packed, $data.Length)) -cne [Convert]::ToBase64String($data)) { throw "$Source changed while it was compressed." }

$folder = Split-Path -Parent $Destination
if ($folder) { New-Item -ItemType Directory -Force -Path $folder | Out-Null }
$file = [IO.File]::Create($Destination)
try {
    $file.Write([Text.Encoding]::ASCII.GetBytes('EI-LZMS1'), 0, 8)
    $file.Write([BitConverter]::GetBytes([uint64]$data.Length), 0, 8)
    $file.Write($packed, 0, $packed.Length)
} finally { $file.Dispose() }
Write-Output ('{0}: {1:n0} -> {2:n0} bytes' -f (Split-Path -Leaf $Source), $data.Length, $packed.Length)
