// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using SafeSign.Formats.Vsix;

namespace SafeSign.Formats.Tests;

/// <summary>Holds the signer to OPC naming rules and to the errors the tool reports.</summary>
public sealed partial class VsixFileSignerTests
{
    /// <summary>The root relationships part.</summary>
    private const string RootRelationshipsName = "_rels/.rels";

    /// <summary>The unsigned package file.</summary>
    private const string InputName = "sample.vsix";

    /// <summary>The start of a content types document with the defaults every fixture needs.</summary>
    private const string TypesStart =
        """<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="vsixmanifest" ContentType="text/xml"/>""";

    /// <summary>Reports unreadable package XML as invalid data and leaves the input alone.</summary>
    /// <param name="part">The part that receives the malformed XML.</param>
    /// <param name="content">The malformed XML.</param>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    [Arguments(TypesName, "")]
    [Arguments(TypesName, "<Types")]
    [Arguments(TypesName, "not xml")]
    [Arguments(TypesName, "<!DOCTYPE Types []><Types/>")]
    [Arguments(RootRelationshipsName, "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship")]
    public async Task MalformedXml_IsReportedAsInvalidData(string part, string content, CancellationToken cancellationToken) =>
        await Assert.That(await SignFailureAsync(part, content, cancellationToken)).IsTypeOf<InvalidDataException>();

    /// <summary>Refuses metadata far larger than any real package declares, so a compressed part cannot exhaust memory.</summary>
    /// <param name="part">The oversized part.</param>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    [Arguments(TypesName)]
    [Arguments(RootRelationshipsName)]
    public async Task OversizedMetadata_IsReportedAsInvalidData(string part, CancellationToken cancellationToken)
    {
        const int paddingLength = 17 * 1024 * 1024;
        var content = part == TypesName
            ? $"{TypesStart}<!--{new string(' ', paddingLength)}--></Types>"
            : $"<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><!--{new string(' ', paddingLength)}--></Relationships>";

        await Assert.That(await SignFailureAsync(part, content, cancellationToken)).IsTypeOf<InvalidDataException>();
    }

    /// <summary>Refuses names that cannot be written into a signature reference.</summary>
    /// <param name="name">The part name.</param>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    [Arguments("query?.dll")]
    [Arguments("fragment#.dll")]
    [Arguments("control\u0001.dll")]
    [Arguments("tab\t.dll")]
    [Arguments("noncharacter\uFFFF.dll")]
    public async Task UnwritablePartName_IsReportedAsInvalidData(string name, CancellationToken cancellationToken) =>
        await Assert.That(await SignFailureAsync(name, "content", cancellationToken)).IsTypeOf<InvalidDataException>();

    /// <summary>Keeps one root relationships part when the existing one is cased differently.</summary>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public Task DifferentlyCasedRootRelationships_AreExtended(CancellationToken cancellationToken) =>
        VerifySignedPartsAsync(
            [
                new(TypesName, $"{TypesStart}<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/></Types>"),
                new("_RELS/.RELS", """<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>"""),
            ],
            cancellationToken);

    /// <summary>Applies an override whose part name differs from the archive only in case.</summary>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public Task DifferentlyCasedOverride_SetsTheReferenceType(CancellationToken cancellationToken) =>
        VerifySignedPartsAsync(
            [
                new(TypesName, $"{TypesStart}<Default Extension=\"dll\" ContentType=\"default/type\"/><Override PartName=\"/LIB.dll\" ContentType=\"override/type\"/></Types>"),
                new("lib.DLL", "library"),
            ],
            cancellationToken);

    /// <summary>Accepts a root relationships override cased differently instead of declaring the part twice.</summary>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public Task DifferentlyCasedRootOverride_IsReused(CancellationToken cancellationToken) =>
        VerifySignedPartsAsync(
            [new(TypesName, $"{TypesStart}<Override PartName=\"/_RELS/.rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/></Types>")],
            cancellationToken);

    /// <summary>Refuses an override that claims a signature part under another case.</summary>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public async Task DifferentlyCasedSignatureOverride_IsReportedAsInvalidData(CancellationToken cancellationToken)
    {
        const string types = $"{TypesStart}<Override PartName=\"/Package/Services/Digital-Signature/origin.psdor\" ContentType=\"a/b\"/></Types>";

        await Assert.That(await SignFailureAsync(TypesName, types, cancellationToken)).IsTypeOf<InvalidDataException>();
    }

    /// <summary>Refuses repeated declarations, which make the package unreadable to other OPC implementations.</summary>
    /// <param name="declarations">The content type declarations.</param>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    [Arguments("<Default Extension=\"DLL\" ContentType=\"a/b\"/><Default Extension=\"dll\" ContentType=\"a/b\"/>")]
    [Arguments("<Override PartName=\"/a.dll\" ContentType=\"a/b\"/><Override PartName=\"/A.dll\" ContentType=\"c/d\"/>")]
    public async Task RepeatedContentType_IsReportedAsInvalidData(string declarations, CancellationToken cancellationToken) =>
        await Assert.That(await SignFailureAsync(TypesName, $"{TypesStart}{declarations}</Types>", cancellationToken)).IsTypeOf<InvalidDataException>();

#if NET11_0_OR_GREATER
    /// <summary>Refuses an entry marked as encrypted. .NET 10 cannot see the mark.</summary>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public async Task EncryptedPart_IsReportedAsInvalidData(CancellationToken cancellationToken)
    {
        const int flagsOffset = 8;
        var folder = Directory.CreateTempSubdirectory("safesign-vsix-encrypted-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            var input = Path.Combine(folder.FullName, InputName);
            await CreateUnsignedAsync(input, [], relationships: false);
            var package = await File.ReadAllBytesAsync(input, cancellationToken);

            // Bit 0 of the flags in the first central directory header marks that entry as encrypted.
            package[package.AsSpan().IndexOf("PK\u0001\u0002"u8) + flagsOffset] |= 1;
            await File.WriteAllBytesAsync(input, package, cancellationToken);

            await Assert.That(async () => await new VsixFileSigner().SignAsync(new(input, input, provider.CreateSession()), cancellationToken))
                .Throws<InvalidDataException>();
            await Assert.That(await File.ReadAllBytesAsync(input, cancellationToken)).IsEquivalentTo(package);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }
#endif

    /// <summary>Never sizes a buffer from a declared metadata length, which a damaged archive can set to anything.</summary>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public async Task HugeDeclaredMetadataLength_IsNotAllocated(CancellationToken cancellationToken)
    {
        const int uncompressedSizeOffset = 24;
        const uint declaredLength = 0x90000000;
        var folder = Directory.CreateTempSubdirectory("safesign-vsix-length-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            var input = Path.Combine(folder.FullName, InputName);
            await CreateUnsignedAsync(input, [], relationships: false);
            var package = await File.ReadAllBytesAsync(input, cancellationToken);

            // The content types are the first central directory header.
            BinaryPrimitives.WriteUInt32LittleEndian(package.AsSpan(package.AsSpan().IndexOf("PK\u0001\u0002"u8) + uncompressedSizeOffset), declaredLength);
            await File.WriteAllBytesAsync(input, package, cancellationToken);

            Exception? failure = null;
            try
            {
                await new VsixFileSigner().SignAsync(new(input, input, provider.CreateSession()), cancellationToken);
            }
            catch (InvalidDataException exception)
            {
                failure = exception;
            }

            // .NET 11 rejects the length mismatch; .NET 10 reads what is there, so the result must then verify.
            if (failure is null)
            {
                await Assert.That(await VsixSignatureOracle.FindProblemAsync(input, provider.Certificate, cancellationToken)).IsNull();
            }
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Signs with each digest, a certificate chain, a timestamp and existing relationships, on every platform.</summary>
    /// <param name="algorithm">The digest algorithm.</param>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    [Arguments("SHA256")]
    [Arguments("SHA384")]
    [Arguments("SHA512")]
    public async Task EveryDigest_VerifiesWithTimestampAndChain(string algorithm, CancellationToken cancellationToken)
    {
        const int longNameLength = 300;
        var folder = Directory.CreateTempSubdirectory("safesign-vsix-digest-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            using var authority = new VsixTestTimestampAuthority();
            var input = Path.Combine(folder.FullName, InputName);
            await CreateUnsignedAsync(input, "payload"u8.ToArray(), relationships: true);
            await using (var archive = await ZipFile.OpenAsync(input, ZipArchiveMode.Update, cancellationToken))
            {
                await WriteEntryAsync(archive, $"{new string('n', longNameLength)}.dll", [1]);
            }

            var session = provider.CreateSession() with
            {
                DigestAlgorithm = new(algorithm),
                Certificate = new(provider.Certificate, [provider.Certificate]),
                Timestamp = new(new("https://tsa.example.test/timestamp"), HashAlgorithmName.SHA256, authority),
            };

            await new VsixFileSigner().SignAsync(new(input, input, session), cancellationToken);

            await Assert.That(await VsixSignatureOracle.FindProblemAsync(input, provider.Certificate, cancellationToken)).IsNull();
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Refuses a package whose relationships already point at a signature origin.</summary>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public async Task ExistingOriginRelationship_IsRefused(CancellationToken cancellationToken)
    {
        const string relationships =
            """<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="o" Type="x/digital-signature/origin" Target="o"/></Relationships>""";

        await Assert.That(await SignFailureAsync(RootRelationshipsName, relationships, cancellationToken)).IsTypeOf<NotSupportedException>();
    }

    /// <summary>Signs a package holding the given parts and checks it with the independent verifier.</summary>
    /// <param name="parts">The parts that replace or join the basic fixture.</param>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous check.</returns>
    private static async Task VerifySignedPartsAsync(VsixTextPart[] parts, CancellationToken cancellationToken)
    {
        var folder = Directory.CreateTempSubdirectory("safesign-vsix-parts-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            var input = Path.Combine(folder.FullName, InputName);
            await using (var archive = await ZipFile.OpenAsync(input, ZipArchiveMode.Create, cancellationToken))
            {
                await WriteEntryAsync(archive, "extension.vsixmanifest", "<PackageManifest/>"u8.ToArray());
                foreach (var part in parts)
                {
                    await WriteEntryAsync(archive, part.Name, Encoding.UTF8.GetBytes(part.Content));
                }
            }

            await new VsixFileSigner().SignAsync(new(input, input, provider.CreateSession()), cancellationToken);

            await Assert.That(await VsixSignatureOracle.FindProblemAsync(input, provider.Certificate, cancellationToken)).IsNull();
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Signs a fixture with one part replaced or added, expecting a refusal that changes nothing.</summary>
    /// <param name="name">The part name.</param>
    /// <param name="content">The part text.</param>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>The exception the signer threw, or null when it signed.</returns>
    private static async Task<Exception?> SignFailureAsync(string name, string content, CancellationToken cancellationToken)
    {
        var folder = Directory.CreateTempSubdirectory("safesign-vsix-hardening-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            var input = Path.Combine(folder.FullName, InputName);
            await CreateUnsignedAsync(input, [], relationships: false);
            await using (var archive = await ZipFile.OpenAsync(input, ZipArchiveMode.Update, cancellationToken))
            {
                archive.GetEntry(name)?.Delete();
                await WriteEntryAsync(archive, name, Encoding.UTF8.GetBytes(content));
            }

            var original = await File.ReadAllBytesAsync(input, cancellationToken);
            Exception? failure = null;
            try
            {
                await new VsixFileSigner().SignAsync(new(input, input, provider.CreateSession()), cancellationToken);
            }
            catch (Exception exception)
            {
                failure = exception;
            }

            await Assert.That(await File.ReadAllBytesAsync(input, cancellationToken)).IsEquivalentTo(original);
            await Assert.That(Directory.GetFiles(folder.FullName)).Count().IsEqualTo(1);
            return failure;
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>One text part of a hand-written package.</summary>
    /// <param name="Name">The part name.</param>
    /// <param name="Content">The part text.</param>
    private sealed record VsixTextPart(string Name, string Content);
}
