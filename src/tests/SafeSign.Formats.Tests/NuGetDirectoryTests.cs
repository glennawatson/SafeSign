// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using SafeSign.Formats.NuGet;

namespace SafeSign.Formats.Tests;

/// <summary>Checks the single-disk ZIP32 directory required for NuGet author signatures.</summary>
public sealed class NuGetDirectoryTests
{
    /// <summary>The length of an uncommented ZIP end record.</summary>
    private const int EndSize = 22;

    /// <summary>The local plus central header lengths, including the two signature entry names.</summary>
    private const int SignatureOverhead = 30 + 46 + (2 * 14);

    /// <summary>Checks the independent representation limits without allocating a multi-gigabyte package.</summary>
    /// <returns>The boundary checks.</returns>
    [Test]
    public Task SigningLimits() => VerifyLimitsAsync(1);

    /// <summary>Checks the version, OID and base64 digest used in a NuGet primary signature.</summary>
    /// <returns>The signature content checks.</returns>
    [Test]
    public Task SignatureDeclaresItsHashAlgorithm() => VerifyHashesAsync("package hash"u8.ToArray());

    /// <summary>Checks the records of a small one-entry archive against the ZIP32 requirements.</summary>
    /// <returns>The directory checks.</returns>
    [Test]
    public Task InconsistentDirectoryIsRejected() => VerifyRecordsAsync("example"u8.ToArray());

    /// <summary>Checks that removing signatures preserves neighboring entries regardless of where the signature was stored.</summary>
    /// <returns>The entry and contents checks.</returns>
    [Test]
    public Task RemovingSignaturesPreservesOtherEntries() => VerifyRemovalAsync("example"u8.ToArray(), 1);

    /// <summary>Checks signature text for all supported digests against independent SHA-2 and base64 implementations.</summary>
    /// <param name="content">The bytes of the unsigned package.</param>
    /// <returns>The signed content checks.</returns>
    internal static async Task VerifyHashesAsync(byte[] content)
    {
        (HashAlgorithmName Algorithm, string Oid, byte[] Digest)[] algorithms =
        [
            (HashAlgorithmName.SHA256, "2.16.840.1.101.3.4.2.1", SHA256.HashData(content)),
            (HashAlgorithmName.SHA384, "2.16.840.1.101.3.4.2.2", SHA384.HashData(content)),
            (HashAlgorithmName.SHA512, "2.16.840.1.101.3.4.2.3", SHA512.HashData(content)),
        ];
        foreach (var (algorithm, oid, digest) in algorithms)
        {
            var text = Encoding.UTF8.GetString(NuGetFileSigner.CreateSignatureContent(algorithm, digest));
            await Assert.That(text).IsEqualTo($"Version:1\n\n{oid}-Hash:{Convert.ToBase64String(digest)}\n\n");
        }

        _ = Assert.Throws<NotSupportedException>(() => NuGetFileSigner.CreateSignatureContent(new("unsupported"), content));
    }

    /// <summary>Checks removal on unsigned, signed, duplicate-signature and empty archives.</summary>
    /// <param name="payload">The original entry contents.</param>
    /// <param name="position">The signature position relative to the two data entries.</param>
    /// <returns>The directory and data checks.</returns>
    internal static async Task VerifyRemovalAsync(byte[] payload, int position)
    {
        var signature = NuGetFileSigner.SignatureEntryPath;
        string[] names = ["first", "second"];
        var ordered = names.ToList();
        ordered.Insert(position, signature);
        var package = await WritePackageAsync(ordered, payload);
        var unsigned = NuGetSignatureArchive.RemoveSignature(package);
        await using var stream = new MemoryStream(unsigned);
        await using var contents = new ZipArchive(stream, ZipArchiveMode.Read);
        await Assert.That(contents.Entries.Select(static entry => entry.FullName).SequenceEqual(names)).IsTrue();
        foreach (var entry in contents.Entries)
        {
            await using var input = await entry.OpenAsync(CancellationToken.None);
            await using var output = new MemoryStream();
            await input.CopyToAsync(output, CancellationToken.None);
            await Assert.That(output.ToArray().AsSpan().SequenceEqual(payload)).IsTrue();
        }

        var duplicate = await WritePackageAsync([signature, .. names, signature], payload);
        _ = Assert.Throws<InvalidDataException>(() => NuGetSignatureArchive.RemoveSignature(duplicate));
        var empty = await WritePackageAsync([], payload);
        await Assert.That(NuGetSignatureArchive.RemoveSignature(empty)).IsSameReferenceAs(empty);
        var truncated = empty[..^1];
        _ = Assert.Throws<InvalidDataException>(() => NuGetSignatureArchive.ReadDirectory(truncated));
        byte[] trailing = [.. empty, 0];
        _ = Assert.Throws<InvalidDataException>(() => NuGetSignatureArchive.ReadDirectory(trailing));
    }

    /// <summary>Checks exact and adjacent output size and entry count limits for a signature.</summary>
    /// <param name="signatureLength">The CMS payload length.</param>
    /// <returns>The size checks.</returns>
    internal static async Task VerifyLimitsAsync(int signatureLength)
    {
        var maximumInput = Array.MaxLength - signatureLength - SignatureOverhead;
        const int lastAllowedCount = ushort.MaxValue - 2;
        await Assert.That(NuGetSignatureArchive.GetSignedPackageLength(maximumInput, signatureLength, lastAllowedCount)).IsEqualTo(Array.MaxLength);
        _ = Assert.Throws<InvalidDataException>(() => NuGetSignatureArchive.GetSignedPackageLength(maximumInput + 1, signatureLength, 0));
        _ = Assert.Throws<InvalidDataException>(() => NuGetSignatureArchive.GetSignedPackageLength(0, signatureLength, lastAllowedCount + 1));
    }

    /// <summary>Checks that valid archives round-trip, but inconsistent single-disk counts and offsets are rejected.</summary>
    /// <param name="contents">Uncompressed entry bytes.</param>
    /// <returns>The directory checks.</returns>
    internal static async Task VerifyRecordsAsync(byte[] contents)
    {
        var original = await WritePackageAsync(["data"], contents);
        var end = original.Length - EndSize;
        const int directoryOffsetField = 16;
        var directory = BinaryPrimitives.ReadInt32LittleEndian(original.AsSpan(end + directoryOffsetField));
        const int diskNumber = 4;
        const int directoryDisk = 6;
        const int entriesOnDisk = 8;
        const int entriesTotal = 10;
        foreach (var (offset, value) in new (int Offset, ushort Value)[] { (diskNumber, 1), (directoryDisk, 1), (entriesOnDisk, 0), (entriesTotal, ushort.MaxValue) })
        {
            var copy = original.ToArray();
            BinaryPrimitives.WriteUInt16LittleEndian(copy.AsSpan(end + offset), value);
            _ = Assert.Throws<InvalidDataException>(() => NuGetSignatureArchive.ReadDirectory(copy));
        }

        const int directorySizeField = 12;
        foreach (var offset in new[] { directorySizeField, directoryOffsetField })
        {
            var copy = original.ToArray();
            BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(end + offset), uint.MaxValue);
            _ = Assert.Throws<InvalidDataException>(() => NuGetSignatureArchive.ReadDirectory(copy));
        }

        VerifyHeaderFields(original, end, directory);
        byte[] gap = [.. original.AsSpan(0, end), 0, .. original.AsSpan(end)];
        var modified = DateTime.UnixEpoch;
        _ = Assert.Throws<InvalidDataException>(() => NuGetSignatureArchive.AddSignature(gap, contents, modified));
        var signed = NuGetSignatureArchive.AddSignature(original, contents, modified);
        _ = Assert.Throws<InvalidDataException>(() => NuGetSignatureArchive.AddSignature(signed, contents, modified));
        await Assert.That(NuGetSignatureArchive.RemoveSignature(signed).AsSpan().SequenceEqual(original)).IsTrue();
    }

    /// <summary>Writes the supplied entries with the managed ZIP writer.</summary>
    /// <param name="names">The ordered names, including any duplicate signature entry.</param>
    /// <param name="contents">The bytes to store in each entry.</param>
    /// <returns>The closed archive.</returns>
    private static async Task<byte[]> WritePackageAsync(IEnumerable<string> names, byte[] contents)
    {
        await using var buffer = new MemoryStream();
        await using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var name in names)
            {
                await using var entry = await archive.CreateEntry(name).OpenAsync(CancellationToken.None);
                await entry.WriteAsync(contents, CancellationToken.None);
            }
        }

        return buffer.ToArray();
    }

    /// <summary>Checks header signatures, record lengths, local offsets, and the ZIP64 locator.</summary>
    /// <param name="original">The valid source archive.</param>
    /// <param name="end">The end record offset.</param>
    /// <param name="directory">The central header offset.</param>
    private static void VerifyHeaderFields(byte[] original, int end, int directory)
    {
        const int extraLength = 30;
        const int localOffset = 42;
        const int locatorSize = 20;
        const uint locator = 0x07064b50;
        const int centralSize = 12;
        const int centralOffset = 16;
        foreach (var (position, value) in new (int Position, uint Value)[]
        {
            (directory, 0),
            (directory + extraLength, ushort.MaxValue),
            (directory + localOffset, (uint)directory),
            (end - locatorSize, locator),
            (end + centralSize, 1),
            (end + centralSize, (uint)original.Length),
        })
        {
            var copy = original.ToArray();
            BinaryPrimitives.WriteUInt32LittleEndian(copy.AsSpan(position), value);
            _ = Assert.Throws<InvalidDataException>(() => NuGetSignatureArchive.ReadDirectory(copy));
        }

        var truncated = original.ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(truncated.AsSpan(end + centralSize), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(truncated.AsSpan(end + centralOffset), (uint)end);
        _ = Assert.Throws<InvalidDataException>(() => NuGetSignatureArchive.ReadDirectory(truncated));
    }
}
