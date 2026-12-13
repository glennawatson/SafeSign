// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Binary;
using System.Formats.Asn1;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text;
using System.Xml.Linq;
using SafeSign.Formats.Appx;

namespace SafeSign.Formats.Tests;

/// <summary>Checks that ZIP64 records survive APPX signature replacement and that the code integrity catalog is signed.</summary>
public sealed class AppxBundleTests
{
    /// <summary>The byte length of a standard ZIP end record without a comment.</summary>
    private const int EndLength = 22;

    /// <summary>Checks invalid structural records and required parts before signing.</summary>
    /// <returns>The rejection checks.</returns>
    [Test]
    public Task InvalidPackageIdentifiesTheBrokenPart() => VerifyPackageRecordsAsync("small block map"u8.ToArray());

    /// <summary>Checks signature declarations in self-closing or prefixed content type manifests.</summary>
    /// <returns>The XML checks.</returns>
    [Test]
    public Task SignatureIsDeclaredInTheManifestNamespace() => VerifyManifestAsync("example");

    /// <summary>Signs a small bundle using a ZIP64 trailer with and without legacy sentinel fields.</summary>
    /// <param name="sentinels">Whether the legacy fields refer the reader to the ZIP64 trailer.</param>
    /// <returns>The archive and signature checks.</returns>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public Task Zip64BundleRetainsCatalog(bool sentinels) => VerifyBundleAsync(sentinels, "test catalog"u8.ToArray());

    /// <summary>Checks missing, malformed, and out-of-range headers with an ordinary two-entry APPX.</summary>
    /// <param name="blockMap">The payload in the first ZIP entry.</param>
    /// <returns>The invalid archive checks.</returns>
    internal static async Task VerifyPackageRecordsAsync(byte[] blockMap)
    {
        const int directoryField = 16;
        const int localOffsetField = 42;
        const int compressionField = 10;
        const int compressedSizeField = 20;
        const int locatorLength = 20;
        const int locatorRecordOffset = 8;
        const int zip64RecordLength = 56;
        var zip = WritePackage(blockMap, "<Types/>", true);
        var end = zip.Length - EndLength;
        var central = BinaryPrimitives.ReadInt32LittleEndian(zip.AsSpan(end + directoryField));
        using var provider = new TestFormatSigningProvider();
        var session = provider.CreateSession();
        await RejectAsync([], "End of Central Directory");
        await RejectAsync(new byte[EndLength + blockMap.Length], "End of Central Directory");
        await RejectAsync(WritePackage(blockMap, "<Types/>", false), AppxPackageSigning.BlockMapEntryName);
        await RejectAsync(WritePackage(blockMap, "<broken", true), "valid XML");
        await RejectAsync(WritePackage(blockMap, "<Manifest/>", true), "Types root");
        foreach (var (offset, value, hint) in new (int Offset, uint Value, string Hint)[]
        {
            (0, 0, "local file header"), (central + localOffsetField, (uint)zip.Length, "local file header"),
            (central + compressedSizeField, uint.MaxValue, "Truncated ZIP entry"), (central + compressionField, ushort.MaxValue, "compression method"),
            (end + directoryField, uint.MaxValue, "central directory"), (end + directoryField - sizeof(int), uint.MaxValue, "central directory"),
        })
        {
            var damaged = zip.ToArray();
            BinaryPrimitives.WriteUInt32LittleEndian(damaged.AsSpan(offset), value);
            await RejectAsync(damaged, hint);
        }

        var zip64 = WithZip64Trailer(zip, true);
        var locator = zip64.Length - EndLength - locatorLength;
        foreach (var offset in new[] { ulong.MaxValue, (ulong)locator, (ulong)(locator - zip64RecordLength - 1) })
        {
            var damaged = zip64.ToArray();
            BinaryPrimitives.WriteUInt64LittleEndian(damaged.AsSpan(locator + locatorRecordOffset), offset);
            await RejectAsync(damaged, "Zip64 End");
        }

        async Task RejectAsync(byte[] bytes, string hint)
        {
            var error = await Assert.ThrowsAsync<InvalidDataException>(async () => _ = await AppxPackageSigning.SignZipBytesAsync(bytes, session, CancellationToken.None));
            await Assert.That(error!.Message).Contains(hint);
        }
    }

    /// <summary>Checks that signatures are declared by a real Override element, not a match inside a comment.</summary>
    /// <param name="suffix">The manifest namespace suffix.</param>
    /// <returns>The signed package checks.</returns>
    internal static async Task VerifyManifestAsync(string suffix)
    {
        var ns = $"urn:test:{suffix}";
        const string part = "/AppxSignature.p7x";
        const string type = "application/vnd.ms-appx.signature";
        using var provider = new TestFormatSigningProvider();
        foreach (var xml in new[]
        {
            $"<p:Types xmlns:p='{ns}'/>",
            $"<p:Types xmlns:p='{ns}'><!--{part}--><p:Override PartName='/other' ContentType='text/plain'/></p:Types>",
            $"<Types xmlns='{ns}'><Override PartName='{part}' ContentType='incorrect'/></Types>",
            $"<Types xmlns='{ns}'><Override PartName='{part}' ContentType='{type}'/></Types>",
        })
        {
            var signed = await AppxPackageSigning.SignZipBytesAsync(WritePackage([1], xml, true), provider.CreateSession(), CancellationToken.None);
            var bytes = PackageFormatTests.ReadZipEntryBytes(signed, AppxPackageSigning.ContentTypesEntryName)!;
            await using var input = new MemoryStream(bytes);
            var root = XElement.Load(input);
            var declaration = root.Elements(XName.Get("Override", ns)).Single(static element => (string?)element.Attribute("PartName") == part);
            await Assert.That((string?)declaration.Attribute("ContentType")).IsEqualTo(type);
            if (xml.Contains(type, StringComparison.Ordinal))
            {
                await Assert.That(Encoding.UTF8.GetString(bytes)).IsEqualTo(xml);
            }
        }
    }

    /// <summary>Checks the catalog bytes, signature, and independently decoded AXCI hash after two signing passes.</summary>
    /// <param name="sentinels">Whether to fill legacy trailer fields with sentinels.</param>
    /// <param name="catalog">The code integrity catalog bytes.</param>
    /// <returns>The bundle checks.</returns>
    internal static async Task VerifyBundleAsync(bool sentinels, byte[] catalog)
    {
        var token = CancellationToken.None;
        await using var input = new MemoryStream();
        await using (var archive = new ZipArchive(input, ZipArchiveMode.Create, leaveOpen: true))
        {
            WritePart(archive, AppxPackageSigning.ContentTypesEntryName, "<Types></Types>"u8);
            WritePart(archive, AppxPackageSigning.BundleManifestEntryName, "<Bundle/>"u8);
            WritePart(archive, AppxPackageSigning.BlockMapEntryName, "<BlockMap/>"u8);
            WritePart(archive, AppxPackageSigning.CodeIntegrityEntryName, catalog);
        }

        var zip = WithZip64Trailer(input.ToArray(), sentinels);
        using var provider = new TestFormatSigningProvider();
        var session = provider.CreateSession();
        var signed = await AppxPackageSigning.SignZipBytesAsync(zip, session, token);
        signed = await AppxPackageSigning.SignZipBytesAsync(signed, session, token);
        var catalogBytes = PackageFormatTests.ReadZipEntryBytes(signed, AppxPackageSigning.CodeIntegrityEntryName);
        await Assert.That(catalogBytes.AsSpan().SequenceEqual(catalog)).IsTrue();
        var embedded = PackageFormatTests.ReadZipEntryBytes(signed, AppxPackageSigning.SignatureEntryName)!;
        await Assert.That(embedded.AsSpan().StartsWith("PKCX"u8)).IsTrue();
        var cms = new SignedCms();
        cms.Decode(embedded.AsSpan("PKCX"u8.Length));
        cms.CheckSignature(verifySignatureOnly: true);
        var indirect = new AsnReader(cms.ContentInfo.Content, AsnEncodingRules.DER).ReadSequence();
        var sip = indirect.ReadSequence();
        var guid = new Guid("0F5F58B3-AADE-4B9A-A434-95742D92ECEB");
        _ = sip.ReadObjectIdentifier();
        var info = sip.ReadSequence();
        _ = info.ReadInteger();
        await Assert.That(new Guid(info.ReadOctetString())).IsEqualTo(guid);
        var digestInfo = indirect.ReadSequence();
        _ = digestInfo.ReadSequence();
        var digest = digestInfo.ReadOctetString();
        byte[] suffix = [.. "AXCI"u8, .. SHA256.HashData(catalog)];
        await Assert.That(digest.AsSpan().EndsWith(suffix)).IsTrue();
    }

    /// <summary>Creates a minimal package for structural and manifest checks.</summary>
    /// <param name="blockMap">The first entry bytes, when present.</param>
    /// <param name="types">The content type manifest.</param>
    /// <param name="includeMap">Whether to create the required block map.</param>
    /// <returns>The ZIP archive.</returns>
    private static byte[] WritePackage(byte[] blockMap, string types, bool includeMap)
    {
        using var input = new MemoryStream();
        using (var archive = new ZipArchive(input, ZipArchiveMode.Create, leaveOpen: true))
        {
            if (includeMap)
            {
                WritePart(archive, AppxPackageSigning.BlockMapEntryName, blockMap);
            }

            WritePart(archive, AppxPackageSigning.ContentTypesEntryName, Encoding.UTF8.GetBytes(types));
        }

        return input.ToArray();
    }

    /// <summary>Writes a stored entry, independently of the SafeSign ZIP writer.</summary>
    /// <param name="archive">The open archive.</param>
    /// <param name="name">The entry path.</param>
    /// <param name="bytes">The uncompressed entry.</param>
    private static void WritePart(ZipArchive archive, string name, ReadOnlySpan<byte> bytes)
    {
        using var entry = archive.CreateEntry(name, CompressionLevel.NoCompression).Open();
        entry.Write(bytes);
    }

    /// <summary>Writes ZIP64 end and locator records as defined in PKWARE APPNOTE 4.3.14 and 4.3.15.</summary>
    /// <param name="archive">The archive with a standard comment-free end record.</param>
    /// <param name="sentinels">Whether to retain the original unsigned fields or use ZIP64 sentinels.</param>
    /// <returns>An archive readable using either layout.</returns>
    private static byte[] WithZip64Trailer(byte[] archive, bool sentinels)
    {
        const int endLength = 22;
        const int entryCount = 10;
        const int directorySize = 12;
        const int directoryOffset = 16;
        const int diskEntries = 8;
        const uint zip64End = 0x06064B50;
        const uint zip64Locator = 0x07064B50;
        const ulong recordSize = 44;
        const ushort version = 45;
        var end = archive.AsSpan(archive.Length - endLength);
        var count = BinaryPrimitives.ReadUInt16LittleEndian(end[entryCount..]);
        using var output = new MemoryStream();
        using var writer = new BinaryWriter(output, Encoding.UTF8, leaveOpen: true);
        writer.Write(archive.AsSpan(0, archive.Length - endLength));
        writer.Write(zip64End);
        writer.Write(recordSize);
        writer.Write(version);
        writer.Write(version);
        writer.Write(0U);
        writer.Write(0U);
        writer.Write((ulong)count);
        writer.Write((ulong)count);
        writer.Write((ulong)BinaryPrimitives.ReadUInt32LittleEndian(end[directorySize..]));
        writer.Write((ulong)BinaryPrimitives.ReadUInt32LittleEndian(end[directoryOffset..]));
        writer.Write(zip64Locator);
        writer.Write(0U);
        writer.Write((ulong)(archive.Length - endLength));
        writer.Write(1U);
        if (sentinels)
        {
            end[diskEntries..(directoryOffset + sizeof(uint))].Fill(byte.MaxValue);
        }

        writer.Write(end);
        return output.ToArray();
    }
}
