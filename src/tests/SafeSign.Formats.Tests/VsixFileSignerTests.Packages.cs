// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Xml.Linq;
using SafeSign.Formats.Vsix;

namespace SafeSign.Formats.Tests;

/// <summary>Builds small extension packages and verifies their signed contents.</summary>
public sealed partial class VsixFileSignerTests
{
    /// <summary>Checks standard verification and preservation for generated extension content.</summary>
    /// <param name="payload">The extension binary payload.</param>
    /// <param name="timestamp">Whether to request an offline RFC 3161 timestamp.</param>
    /// <param name="relationships">Whether to include existing root and part relationships.</param>
    /// <param name="algorithm">The XML signature digest algorithm.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    internal static async Task VerifyPackageAsync(byte[] payload, bool timestamp = false, bool relationships = false, string algorithm = "SHA256")
    {
        if (!OperatingSystem.IsWindows())
        {
            Skip.Test("WindowsBase's independent OPC signature verifier requires Windows.");
        }

        var folder = Directory.CreateTempSubdirectory("safesign-vsix-oracle-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            using var authority = new VsixTestTimestampAuthority();
            var session = provider.CreateSession() with { DigestAlgorithm = new(algorithm), Certificate = new(provider.Certificate, relationships ? [provider.Certificate] : []) };
            if (timestamp)
            {
                session = session with { Timestamp = new(new("https://tsa.example.test/timestamp"), HashAlgorithmName.SHA256, authority) };
            }

            var input = Path.Combine(folder.FullName, "sample.vsix");
            var output = Path.Combine(folder.FullName, "signed.vsix");
            await CreateUnsignedAsync(input, payload, relationships);
            var original = await File.ReadAllBytesAsync(input);
            await new VsixFileSigner().SignAsync(new(input, output, session), CancellationToken.None);
            await Assert.That(await File.ReadAllBytesAsync(input)).IsEquivalentTo(original);
            await VerifyContentsAsync(output, payload, timestamp);
            await Assert.That(Directory.GetFiles(folder.FullName, "*.p7s").Length).IsEqualTo(0);
            await Assert.That(Directory.GetFiles(folder.FullName, "*.manifest").Length).IsEqualTo(0);
            await Assert.That(await VerifyWithWindowsAsync(output, folder.FullName)).IsEqualTo("Success");
            await using (var archive = await ZipFile.OpenAsync(output, ZipArchiveMode.Update))
            {
                archive.GetEntry(PayloadName)!.Delete();
                await WriteEntryAsync(archive, PayloadName, "tampered"u8.ToArray());
            }

            await Assert.That(await VerifyWithWindowsAsync(output, folder.FullName)).IsEqualTo("InvalidSignature");
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Creates an OPC package containing a VSIX manifest and arbitrary binary content.</summary>
    /// <param name="path">The output archive path.</param>
    /// <param name="payload">The binary part bytes.</param>
    /// <param name="relationships">Whether to add existing OPC relationships.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    private static async Task CreateUnsignedAsync(string path, byte[] payload, bool relationships)
    {
        await using var archive = await ZipFile.OpenAsync(path, ZipArchiveMode.Create);
        var types = """
            <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
              <Default Extension="vsixmanifest" ContentType="text/xml"/>
              <Default Extension="dll" ContentType="application/octet-stream"/>
              <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
              <Override PartName="/extension.dll" ContentType="application/octet-stream"/>
              <Override PartName="/_rels/.rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
            </Types>
            """u8.ToArray();
        var manifest = """
            <PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
              <Metadata><Identity Id="SafeSign.Test" Version="1.0" Language="en-US" Publisher="SafeSign"/>
              <DisplayName>SafeSign Test</DisplayName><Description>Generated test fixture</Description></Metadata>
            </PackageManifest>
            """u8.ToArray();
        await WriteEntryAsync(archive, TypesName, types);
        await WriteEntryAsync(archive, "extension.vsixmanifest", manifest);
        await WriteEntryAsync(archive, PayloadName, payload);
        if (relationships)
        {
            await WriteRelationshipsAsync(archive);
        }
    }

    /// <summary>Adds existing root and part relationships to exercise the OPC transform.</summary>
    /// <param name="archive">The package being created.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    private static async Task WriteRelationshipsAsync(ZipArchive archive)
    {
        var relationships = """
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
              <Relationship Id="SafeSignOrigin" Type="urn:safesign:test" Target="extension.dll"/>
              <Relationship Id="ExternalLink" Type="urn:safesign:test" Target="https://example.test/" TargetMode="External"/>
            </Relationships>
            """u8.ToArray();
        await WriteEntryAsync(archive, "_rels/.rels", relationships);
        await WriteEntryAsync(archive, "_rels/extension.dll.rels", relationships);
        await WriteEntryAsync(archive, "empty/", []);
    }

    /// <summary>Checks package content and independently decodes a requested timestamp.</summary>
    /// <param name="path">The signed archive path.</param>
    /// <param name="payload">The original binary bytes.</param>
    /// <param name="timestamp">Whether the XML must contain a timestamp.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    private static async Task VerifyContentsAsync(string path, byte[] payload, bool timestamp)
    {
        await using var archive = await ZipFile.OpenReadAsync(path);
        await Assert.That(archive.Entries.Count(static entry => entry.FullName.EndsWith(".psdsxs", StringComparison.Ordinal))).IsEqualTo(1);
        await VerifyInventoryAsync(archive);
        if (timestamp)
        {
            await using var xmlStream = await archive.Entries.Single(static entry => entry.FullName.EndsWith(".psdsxs", StringComparison.Ordinal)).OpenAsync();
            var xml = await XDocument.LoadAsync(xmlStream, LoadOptions.None, CancellationToken.None);
            var encoded = xml.Descendants().Single(static element => element.Name.LocalName == "EncodedTime").Value;
            var value = xml.Descendants().Single(static element => element.Name.LocalName == "SignatureValue").Value;
            await Assert.That(Rfc3161TimestampToken.TryDecode(Convert.FromBase64String(encoded), out var token, out _)).IsTrue();
            var hash = SHA256.HashData(Convert.FromBase64String(value));
            await Assert.That(token!.TokenInfo.GetMessageHash().ToArray()).IsEquivalentTo(hash);
            await Assert.That(token.VerifySignatureForHash(hash, HashAlgorithmName.SHA256, out _)).IsTrue();
        }

        await using var content = new MemoryStream();
        await using var stream = await archive.GetEntry(PayloadName)!.OpenAsync();
        await stream.CopyToAsync(content);
        await Assert.That(content.ToArray()).IsEquivalentTo(payload);
    }
}
