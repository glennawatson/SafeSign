// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using SafeSign.Signing;

namespace SafeSign.Formats.Tests;

/// <summary>Checks the public format catalog against file extensions and file signatures.</summary>
public sealed class FormatDetectionTests
{
    /// <summary>The compound-file header shared by Windows Installer databases, patches and transforms.</summary>
    private const string CompoundMagic = "D0CF11E0A1B11AE1";

    /// <summary>The ZIP local file header shared by NuGet and APPX.</summary>
    private const string ZipMagic = "504B0304";

    /// <summary>Checks which signer a user gets for each signature or container extension.</summary>
    /// <param name="extension">The file extension.</param>
    /// <param name="magic">The initial bytes in hexadecimal.</param>
    /// <param name="expected">The name of the signer.</param>
    /// <returns>The detected format checks.</returns>
    [Test]
    [Arguments(".EFI", "4D5A", "PE")]
    [Arguments(".cab", "4D534346", "CAB")]
    [Arguments(".cat", "30", "CAT")]
    [Arguments(".msi", CompoundMagic, "MSI")]
    [Arguments(".MSP", CompoundMagic, "MSI")]
    [Arguments(".mst", CompoundMagic, "MSI")]
    [Arguments(".vsix", ZipMagic, "VSIX")]
    [Arguments(".VSIX", ZipMagic, "VSIX")]
    [Arguments(".nupkg", ZipMagic, "NuGet")]
    [Arguments(".SNUPKG", ZipMagic, "NuGet")]
    [Arguments(".appx", ZipMagic, "APPX/MSIX")]
    [Arguments(".msix", ZipMagic, "APPX/MSIX")]
    [Arguments(".appxbundle", ZipMagic, "APPX/MSIX")]
    [Arguments(".MSIXBUNDLE", ZipMagic, "APPX/MSIX")]
    [Arguments(".rpm", "EDABEEDB", "RPM")]
    [Arguments(".psm1", "", "Script")]
    [Arguments(".psd1", "", "Script")]
    [Arguments(".ps1xml", "", "Script")]
    [Arguments(".cdxml", "", "Script")]
    [Arguments(".psc1", "", "Script")]
    [Arguments(".vbe", "", "Script")]
    [Arguments(".wsf", "", "Script")]
    public async Task CatalogSelectsSigner(string extension, string magic, string expected)
    {
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(folder.FullName, $"sample{extension}");
            var bytes = Convert.FromHexString(magic);
            var probe = new FileProbe(path, bytes);
            await Assert.That(probe.Extension).IsEqualTo(extension);
            await Assert.That(FileProbe.HeaderLength).IsGreaterThanOrEqualTo(bytes.Length);
            await File.WriteAllBytesAsync(path, bytes, CancellationToken.None);
            var signer = await FormatCatalog.ResolveSignerAsync(path, CancellationToken.None);
            await Assert.That(signer.Name).IsEqualTo(expected);
            await Assert.That(signer.CanSign(probe)).IsTrue();
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Checks that an extension alone cannot make a damaged archive signable.</summary>
    /// <param name="extension">The unsupported or mismatched file extension.</param>
    /// <returns>The rejection checks.</returns>
    [Test]
    [Arguments(".vsix")]
    [Arguments(".cab")]
    [Arguments(".nupkg")]
    [Arguments(".msi")]
    [Arguments(".rpm")]
    [Arguments(".cat")]
    [Arguments(".msixbundle")]
    [Arguments(".navx")]
    [Arguments(".udeb")]
    public async Task EmptyArchiveIsRejected(string extension)
    {
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(folder.FullName, $"sample{extension}");
            var missing = await Assert.ThrowsAsync<FileNotFoundException>(async () => _ = await FormatCatalog.ResolveSignerAsync(path, CancellationToken.None));
            await Assert.That(missing!.FileName).IsEqualTo(path);
            await File.WriteAllBytesAsync(path, [], CancellationToken.None);
            var unsupported = await Assert.ThrowsAsync<NotSupportedException>(async () => _ = await FormatCatalog.ResolveSignerAsync(path, CancellationToken.None));
            await Assert.That(unsupported!.Message).Contains(extension);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }
}
