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

    /// <summary>Checks preservation of generated PE overlays and the independent digest of the signed NuGet package.</summary>
    /// <returns>The generated package checks.</returns>
    [Test]
    public Task PackageContainsSignedImageAndCorrectDigest() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(NuGetFileSignerTests.VerifyPackageWithDllAsync, iter: SigningCases, threads: 1);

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
