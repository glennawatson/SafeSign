// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.IO.Compression;
using SafeSign.Formats.Vsix;

namespace SafeSign.Formats.Tests;

/// <summary>Checks VSIX signatures with the independent Windows OPC verifier.</summary>
public sealed partial class VsixFileSignerTests
{
    /// <summary>The payload part in synthetic packages.</summary>
    private const string PayloadName = "extension.dll";

    /// <summary>The archive content types part.</summary>
    private const string TypesName = "[Content_Types].xml";

    /// <summary>Signs an extension and detects payload tampering with WindowsBase.</summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public Task SignedPackage_VerifiesAndTamperingFails() => VerifyPackageAsync("test payload"u8.ToArray());

    /// <summary>Checks that malformed ZIP input cannot overwrite an existing destination.</summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public async Task MalformedPackage_PreservesDestination()
    {
        var folder = Directory.CreateTempSubdirectory("safesign-vsix-invalid-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            var input = Path.Combine(folder.FullName, "broken.vsix");
            var output = Path.Combine(folder.FullName, "signed.vsix");
            await File.WriteAllBytesAsync(input, "PK\u0003\u0004"u8.ToArray());
            await File.WriteAllBytesAsync(output, "original"u8.ToArray());
            await Assert.That(async () => await new VsixFileSigner().SignAsync(new(input, output, provider.CreateSession()), CancellationToken.None)).ThrowsException();
            await Assert.That(await File.ReadAllBytesAsync(output)).IsEquivalentTo("original"u8.ToArray());
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Rejects ambiguous package names and existing signatures without modifying the input.</summary>
    /// <param name="entryName">The unsafe or already signed package part.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    [Arguments("../escape.dll")]
    [Arguments("/absolute.dll")]
    [Arguments("folder\\escape.dll")]
    [Arguments("package/services/digital-signature/origin.psdor")]
    [Arguments("duplicate.dll")]
    public Task UnsafePackage_IsUnchanged(string entryName) => VerifyRejectionAsync(entryName);

    /// <summary>Checks transactional rejection of ambiguous packages.</summary>
    /// <param name="entryName">The extra package part name.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    internal static async Task VerifyRejectionAsync(string entryName)
    {
        var folder = Directory.CreateTempSubdirectory("safesign-vsix-reject-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            var input = Path.Combine(folder.FullName, "sample.vsix");
            await CreateUnsignedAsync(input, [], relationships: false);
            await using (var archive = await ZipFile.OpenAsync(input, ZipArchiveMode.Update))
            {
                await WriteEntryAsync(archive, "duplicate.dll", [0]);
                await WriteEntryAsync(archive, entryName, [1]);
            }

            var original = await File.ReadAllBytesAsync(input);
            await Assert.That(async () => await new VsixFileSigner().SignAsync(new(input, input, provider.CreateSession()), CancellationToken.None)).ThrowsException();
            await Assert.That(await File.ReadAllBytesAsync(input)).IsEquivalentTo(original);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Writes one synthetic archive entry without filesystem extraction.</summary>
    /// <param name="archive">The archive being created.</param>
    /// <param name="name">The package part name.</param>
    /// <param name="content">The part bytes.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    private static async Task WriteEntryAsync(ZipArchive archive, string name, byte[] content)
    {
        await using var stream = await archive.CreateEntry(name).OpenAsync();
        await stream.WriteAsync(content);
    }
}
