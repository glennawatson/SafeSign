// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Binary;
using System.IO.Compression;
using SafeSign.Formats.Appx;
using SafeSign.Formats.Compression;
using SafeSign.Formats.NuGet;

namespace SafeSign.Formats.Tests;

/// <summary>Verifies <see cref="NuGetFileSigner"/>, <see cref="AppxFileSigner"/>, and <see cref="NavxFileSigner"/>.</summary>
public sealed class PackageFormatTests
{
    /// <summary>The initial capacity for synthetic ZIP test archives.</summary>
    private const int InitialZipBufferCapacity = 4096;

    /// <summary>The byte length of the <c>NXSB</c> magic marker.</summary>
    private const int NxsbMagicLength = 4;

    /// <summary>The byte offset of the signature block start offset relative to the end of a signed <c>.navx</c> file.</summary>
    private const int NxsbTrailingOffsetDistance = 8;

    /// <summary>Verifies that <see cref="NuGetFileSigner"/> writes <c>.signature.p7s</c> and supports re-signing an already signed <c>.nupkg</c>.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task NuGetFileSigner_EmbedsAndReplacesPrimarySignatureEntry() =>
        VerifyNuGetFileSignerEmbedsAndReplacesPrimarySignatureEntryAsync([]);

    /// <summary>Verifies that <see cref="AppxFileSigner"/> generates <c>AppxBlockMap.xml</c>, <c>[Content_Types].xml</c>, and <c>AppxSignature.p7x</c> with the <c>PKCX</c> header.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task AppxFileSigner_GeneratesBlockMapContentTypesAndPkcxSignature() =>
        VerifyAppxFileSignerGeneratesBlockMapContentTypesAndPkcxSignatureAsync([]);

    /// <summary>Verifies that <see cref="NavxFileSigner"/> preserves the 40-byte <c>NAVX</c> header and content, and appends/replaces the <c>NXSB</c> signature block.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task NavxFileSigner_PreservesNavxHeaderAndAppendsNxsbSignatureBlock() =>
        VerifyNavxFileSignerPreservesNavxHeaderAndAppendsNxsbSignatureBlockAsync([]);

    /// <summary>Verifies that <see cref="NuGetFileSigner"/> writes <c>.signature.p7s</c> and supports re-signing an already signed <c>.nupkg</c>.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifyNuGetFileSignerEmbedsAndReplacesPrimarySignatureEntryAsync(byte[] payload)
    {
        var tempDir = Directory.CreateTempSubdirectory("safesign-nupkg-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            var session = provider.CreateSession();
            var nupkgPath = Path.Combine(tempDir.FullName, "SafeSign.Sample.1.0.0.nupkg");
            await File.WriteAllBytesAsync(nupkgPath, CreateSampleZipPackage("SafeSign.Sample.nuspec", $"<package>{Convert.ToBase64String(payload)}</package>"));

            var signer = new NuGetFileSigner();
            await signer.SignAsync(new(nupkgPath, nupkgPath, session), CancellationToken.None);
            await signer.SignAsync(new(nupkgPath, nupkgPath, session), CancellationToken.None);

            var sigBytes = ReadZipEntryBytes(await File.ReadAllBytesAsync(nupkgPath), NuGetFileSigner.SignatureEntryPath);

            await Assert.That(sigBytes).IsNotNull();
            await Assert.That(sigBytes!.Length).IsGreaterThan(0);
            await Assert.That(sigBytes[0]).IsEqualTo((byte)0x30);
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>Verifies that <see cref="AppxFileSigner"/> generates <c>AppxBlockMap.xml</c>, <c>[Content_Types].xml</c>, and <c>AppxSignature.p7x</c> with the <c>PKCX</c> header.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifyAppxFileSignerGeneratesBlockMapContentTypesAndPkcxSignatureAsync(byte[] payload)
    {
        var tempDir = Directory.CreateTempSubdirectory("safesign-msix-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            var session = provider.CreateSession();
            var msixPath = Path.Combine(tempDir.FullName, "sample.msix");
            await File.WriteAllBytesAsync(msixPath, CreateSampleZipPackage("AppxManifest.xml", $"<Package>{Convert.ToBase64String(payload)}</Package>"));

            var signer = new AppxFileSigner();
            await signer.SignAsync(new(msixPath, msixPath, session), CancellationToken.None);
            await signer.SignAsync(new(msixPath, msixPath, session), CancellationToken.None);

            var msixBytes = await File.ReadAllBytesAsync(msixPath);
            await Assert.That(ReadZipEntryBytes(msixBytes, "AppxBlockMap.xml")).IsNotNull();
            await Assert.That(ReadZipEntryBytes(msixBytes, "[Content_Types].xml")).IsNotNull();

            var p7xBytes = ReadZipEntryBytes(msixBytes, AppxPackageSigning.SignatureEntryName);
            await Assert.That(p7xBytes).IsNotNull();
            await Assert.That(p7xBytes.AsSpan().StartsWith("PKCX"u8)).IsTrue();
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>Verifies that <see cref="NavxFileSigner"/> preserves the 40-byte <c>NAVX</c> header and content, and appends/replaces the <c>NXSB</c> signature block.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifyNavxFileSignerPreservesNavxHeaderAndAppendsNxsbSignatureBlockAsync(byte[] payload)
    {
        var tempDir = Directory.CreateTempSubdirectory("safesign-navx-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            var session = provider.CreateSession();
            var navxPath = Path.Combine(tempDir.FullName, "extension.navx");

            var innerZip = CreateSampleZipPackage("NavxManifest.xml", $"<App>{Convert.ToBase64String(payload)}</App>");
            var navxBytes = new byte[NavxFileSigner.NavxHeaderLength + innerZip.Length];
            "NAVX"u8.CopyTo(navxBytes);
            BinaryPrimitives.WriteInt32LittleEndian(navxBytes.AsSpan(NavxFileSigner.ContentSizeOffset), innerZip.Length);
            "NAVX"u8.CopyTo(navxBytes.AsSpan(NavxFileSigner.SecondMagicOffset));
            innerZip.CopyTo(navxBytes.AsSpan(NavxFileSigner.NavxHeaderLength));
            await File.WriteAllBytesAsync(navxPath, navxBytes);

            var signer = new NavxFileSigner();
            await signer.SignAsync(new(navxPath, navxPath, session), CancellationToken.None);
            await signer.SignAsync(new(navxPath, navxPath, session), CancellationToken.None);

            var signedNavx = await File.ReadAllBytesAsync(navxPath);
            var expectedSigOffset = NavxFileSigner.NavxHeaderLength + innerZip.Length;
            var recordedContentSize = BinaryPrimitives.ReadInt32LittleEndian(signedNavx.AsSpan(NavxFileSigner.ContentSizeOffset));
            var trailingSigOffset = BinaryPrimitives.ReadInt32LittleEndian(signedNavx.AsSpan(signedNavx.Length - NxsbTrailingOffsetDistance));

            await Assert.That(signedNavx.AsSpan().StartsWith("NAVX"u8)).IsTrue();
            await Assert.That(signedNavx.AsSpan(NavxFileSigner.SecondMagicOffset).StartsWith("NAVX"u8)).IsTrue();
            await Assert.That(recordedContentSize).IsEqualTo(innerZip.Length);
            await Assert.That(signedNavx.AsSpan(0, expectedSigOffset).SequenceEqual(navxBytes)).IsTrue();
            await Assert.That(signedNavx.AsSpan(expectedSigOffset).StartsWith("NXSB"u8)).IsTrue();
            await Assert.That(signedNavx.AsSpan(signedNavx.Length - NxsbMagicLength).StartsWith("NXSB"u8)).IsTrue();
            await Assert.That(trailingSigOffset).IsEqualTo(expectedSigOffset);
            await Assert.That(signedNavx[expectedSigOffset + NxsbMagicLength]).IsEqualTo((byte)0x30);
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>Reads an entry's uncompressed bytes from an in-memory ZIP archive, or returns <see langword="null"/> when missing.</summary>
    /// <param name="zipBytes">The ZIP archive bytes.</param>
    /// <param name="entryName">The entry path.</param>
    /// <returns>The entry bytes, or <see langword="null"/>.</returns>
    internal static byte[]? ReadZipEntryBytes(ReadOnlyMemory<byte> zipBytes, string entryName)
    {
        using var stream = MemoryStreams.OpenRead(zipBytes);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        var entry = archive.GetEntry(entryName);
        if (entry is null)
        {
            return null;
        }

        using var entryStream = entry.Open();
        using var copy = MemoryStreams.OpenWrite((int)entry.Length, out var getBytes);
        entryStream.CopyTo(copy);
        return getBytes();
    }

    /// <summary>Creates a sample ZIP archive containing <paramref name="entryName"/> plus <c>AppxBlockMap.xml</c> and <c>[Content_Types].xml</c>.</summary>
    /// <param name="entryName">The primary manifest entry path.</param>
    /// <param name="content">The primary manifest text.</param>
    /// <returns>The serialized ZIP archive bytes.</returns>
    private static byte[] CreateSampleZipPackage(string entryName, string content)
    {
        using var stream = MemoryStreams.OpenWrite(InitialZipBufferCapacity, out var getBytes);
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            WriteZipEntryText(archive, entryName, content);
            WriteZipEntryText(archive, "AppxBlockMap.xml", "<BlockMap xmlns=\"http://schemas.microsoft.com/appx/2010/blockmap\" HashMethod=\"http://www.w3.org/2001/04/xmlenc#sha256\" />");
            WriteZipEntryText(archive, "[Content_Types].xml", "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"></Types>");
        }

        return getBytes();
    }

    /// <summary>Writes a UTF-8 text entry into <paramref name="archive"/>.</summary>
    /// <param name="archive">The target ZIP archive.</param>
    /// <param name="entryName">The entry path.</param>
    /// <param name="content">The text content.</param>
    private static void WriteZipEntryText(ZipArchive archive, string entryName, string content)
    {
        var entry = archive.CreateEntry(entryName, CompressionLevel.Fastest);
        using var writer = new StreamWriter(entry.Open());
        writer.Write(content);
    }
}
