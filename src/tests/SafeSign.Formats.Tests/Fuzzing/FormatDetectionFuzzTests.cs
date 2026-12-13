// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;
using SafeSign.Signing;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>Checks file dispatch with generated suffix bytes and mixed-case extensions.</summary>
public sealed class FormatDetectionFuzzTests
{
    /// <summary>Checks that the intended file format wins regardless of the bytes following its magic.</summary>
    /// <param name="extensions">The extensions sharing a file format.</param>
    /// <param name="magic">The file magic.</param>
    /// <param name="expected">The signer selected by the catalog.</param>
    /// <returns>The dispatch checks.</returns>
    [Test]
    [Arguments(".exe .efi", "4D5A", "PE")]
    [Arguments(".cab", "4D534346", "CAB")]
    [Arguments(".cat", "30", "CAT")]
    [Arguments(".msi .msp .mst", "D0CF11E0A1B11AE1", "MSI")]
    [Arguments(".nupkg .snupkg", "504B0304", "NuGet")]
    [Arguments(".appx .msix .appxbundle .msixbundle", "504B0304", "APPX/MSIX")]
    [Arguments(".rpm", "EDABEEDB", "RPM")]
    public Task CatalogSelectsExpectedFileFormat(string extensions, string magic, string expected) =>
        Gen.Select(Gen.Bool, Gen.Byte.Array[0, 128]).SampleAsync(
            async (upper, suffix) =>
            {
                var directory = Directory.CreateTempSubdirectory();
                try
                {
                    byte[] bytes = [.. Convert.FromHexString(magic), .. suffix];
                    foreach (var extension in extensions.Split(' '))
                    {
                        var path = Path.Combine(directory.FullName, $"package{(upper ? extension.ToUpperInvariant() : extension)}");
                        await File.WriteAllBytesAsync(path, bytes, CancellationToken.None);
                        var signer = await FormatCatalog.ResolveSignerAsync(path, CancellationToken.None);
                        await Assert.That(signer.Name).IsEqualTo(expected);
                        await Assert.That(signer.CanSign(new(path, bytes.AsMemory(0, Math.Min(bytes.Length, FileProbe.HeaderLength))))).IsTrue();
                        await Assert.That(signer.CanSign(new(path, ReadOnlyMemory<byte>.Empty))).IsFalse();
                        await Assert.That(signer.CanSign(new(path, new byte[sizeof(uint)]))).IsFalse();
                    }
                }
                finally
                {
                    directory.Delete(recursive: true);
                }
            },
            iter: 8);

    /// <summary>Checks that a missing file is distinguished from an unsupported format, even with matching initial bytes.</summary>
    /// <returns>The diagnostic checks.</returns>
    [Test]
    public Task UnsupportedPackagesIdentifyTheReason() =>
        Gen.Byte.Array[0, 32].SampleAsync(
            static async bytes =>
            {
                var directory = Directory.CreateTempSubdirectory();
                try
                {
                    foreach (var extension in new[] { ".deb", ".udeb", ".unrecognized" })
                    {
                        var path = Path.Combine(directory.FullName, $"{Convert.ToHexString(bytes)}case{extension}");
                        var missing = await Assert.ThrowsAsync<FileNotFoundException>(async () => _ = await FormatCatalog.ResolveSignerAsync(path, CancellationToken.None));
                        await Assert.That(missing!.FileName).IsEqualTo(path);
                        await File.WriteAllBytesAsync(path, [0, .. bytes], CancellationToken.None);
                        var failure = await Assert.ThrowsAsync<NotSupportedException>(async () => _ = await FormatCatalog.ResolveSignerAsync(path, CancellationToken.None));
                        await Assert.That(failure!.Message).Contains(extension == ".unrecognized" ? "No supported" : "OpenPGP");
                    }
                }
                finally
                {
                    directory.Delete(recursive: true);
                }
            },
            iter: 8);
}
