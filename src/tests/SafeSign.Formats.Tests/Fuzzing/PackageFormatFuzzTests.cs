// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>Checks PackageFormat behavior with generated signing inputs.</summary>
public sealed class PackageFormatFuzzTests
{
    /// <summary>Maximum payload length for generated signing cases.</summary>
    private const int MaxPayloadBytes = 4097;

    /// <summary>Number of generated cases per operation that creates real keys and files.</summary>
    private const int SigningCases = 8;

    /// <summary>Checks structural bounds and XML namespace preservation on generated APPX packages.</summary>
    /// <returns>The APPX checks.</returns>
    [Test]
    public Task AppxDirectoryAndManifestsFollowTheirDeclaredLayout() =>
        Gen.Byte.Array[0, 128].SampleAsync(
            static async bytes =>
            {
                await AppxBundleTests.VerifyPackageRecordsAsync(bytes);
                await AppxBundleTests.VerifyManifestAsync(Convert.ToHexString(bytes));
            },
            iter: SigningCases);

    /// <summary>Checks the IMA key identifier against generated short and full subject key identifiers.</summary>
    /// <returns>The key identifier checks.</returns>
    [Test]
    public Task RpmKeyIdMatchesTheCertificate() => Gen.Byte.Array[1, 32].SampleAsync(RpmHeaderTests.VerifyKeyIdAsync, iter: 32);

    /// <summary>Checks numeric alignment following different byte lengths in RPM headers.</summary>
    /// <returns>The generated header checks.</returns>
    [Test]
    public Task RpmPreservesAlignedNumericFields() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(RpmHeaderTests.VerifyAsync, iter: 32);

    /// <summary>Checks archive bounds and signing ranges for different NAVX and cabinet payload lengths.</summary>
    /// <returns>The generated header checks.</returns>
    [Test]
    public Task ArchiveHeadersBoundTheSignedData() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            static async bytes =>
            {
                PackageHeaderBoundaryTests.VerifyCab(bytes);
                await PackageHeaderBoundaryTests.VerifyNavxAsync(bytes);
            },
            iter: 32);

    /// <summary>Checks that moving the signature within the ZIP does not change the other entries after removal.</summary>
    /// <returns>The generated archive checks.</returns>
    [Test]
    public Task RemovingSignaturePreservesOtherEntries() =>
        Gen.Select(Gen.Byte.Array[0, MaxPayloadBytes], Gen.Int[0, 2]).SampleAsync(NuGetDirectoryTests.VerifyRemovalAsync, iter: 32);

    /// <summary>Checks directory integrity and ZIP32 size limits across different archives and signature sizes.</summary>
    /// <returns>The generated directory checks.</returns>
    [Test]
    public Task NuGetRequiresConsistentDirectoryRecords() =>
        Gen.Select(Gen.Byte.Array[0, MaxPayloadBytes], Gen.Int[0, MaxPayloadBytes]).SampleAsync(
            static async (bytes, length) =>
            {
                await NuGetDirectoryTests.VerifyLimitsAsync(length);
                await NuGetDirectoryTests.VerifyHashesAsync(bytes);
                await NuGetDirectoryTests.VerifyRecordsAsync(bytes);
            },
            iter: 32);

    /// <summary>Verifies the signed integrity-catalog digest for generated ZIP64 bundles.</summary>
    /// <returns>The archive and signature checks.</returns>
    [Test]
    public Task Zip64BundleSignsCatalogContents() =>
        Gen.Select(Gen.Bool, Gen.Byte.Array[1, 1024]).SampleAsync(AppxBundleTests.VerifyBundleAsync, iter: SigningCases, threads: 1);

    /// <summary>Checks preservation of generated PE overlays and the independent digest of the signed NuGet package.</summary>
    /// <returns>The generated package checks.</returns>
    [Test]
    public Task PackageContainsSignedImageAndCorrectDigest() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(NuGetFileSignerTests.VerifyPackageWithDllAsync, iter: SigningCases, threads: 1);

    /// <summary>Checks that choosing a different ECDSA signer cannot enable RSA-only NuGet signatures.</summary>
    /// <returns>The key checks.</returns>
    [Test]
    public Task EcdsaCannotSignNuGetPackage() =>
        Gen.Byte.Array[1, 16].SampleAsync(static bytes => NuGetFileSignerTests.VerifyEcdsaRefusalAsync(Convert.ToHexString(bytes)), iter: SigningCases);

    /// <summary>Verifies that <c>NuGetFileSigner</c> writes <c>.signature.p7s</c> and supports re-signing an already signed <c>.nupkg</c>.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task NuGetFileSigner_EmbedsAndReplacesPrimarySignatureEntry() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            PackageFormatTests.VerifyNuGetFileSignerEmbedsAndReplacesPrimarySignatureEntryAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>AppxFileSigner</c> generates <c>AppxBlockMap.xml</c>, <c>[Content_Types].xml</c>, and <c>AppxSignature.p7x</c> with the <c>PKCX</c> header.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task AppxFileSigner_GeneratesBlockMapContentTypesAndPkcxSignature() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            PackageFormatTests.VerifyAppxFileSignerGeneratesBlockMapContentTypesAndPkcxSignatureAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>NavxFileSigner</c> preserves the 40-byte <c>NAVX</c> header and content, and appends/replaces the <c>NXSB</c> signature block.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task NavxFileSigner_PreservesNavxHeaderAndAppendsNxsbSignatureBlock() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            PackageFormatTests.VerifyNavxFileSignerPreservesNavxHeaderAndAppendsNxsbSignatureBlockAsync,
            iter: SigningCases,
            threads: 1);
}
