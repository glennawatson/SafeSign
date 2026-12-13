// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;
using SafeSign.Signing.Pe;

namespace SafeSign.Signing.Tests.Fuzzing;

/// <summary>Checks PeSigning behavior with generated signing inputs.</summary>
public sealed class PeSigningFuzzTests
{
    /// <summary>Maximum payload length for generated signing cases.</summary>
    private const int MaxPayloadBytes = 4097;

    /// <summary>Number of generated cases per operation that creates real keys and files.</summary>
    private const int SigningCases = 8;

    /// <summary>Checks that an invalid provider signature never replaces any generated image.</summary>
    /// <returns>The signature failure checks.</returns>
    [Test]
    public Task CorruptSignatureDoesNotPublishAnImage() =>
        Gen.Select(Gen.Bool, Gen.Byte.Array[0, MaxPayloadBytes]).SampleAsync(PeSigningTests.VerifyCorruptSignatureAsync, iter: SigningCases, threads: 1);

    /// <summary>Checks the last representable directory location at generated table sizes.</summary>
    /// <returns>The directory checks.</returns>
    [Test]
    public Task DirectoryFitsExactlyBeforeTheLimit() =>
        Gen.Int[1, int.MaxValue].SampleAsync(PeLayoutTests.VerifyDirectoryAsync, iter: 64);

    /// <summary>Checks PE32 and PE32+ parser diagnostics across generated file offsets and sizes.</summary>
    /// <param name="field">The field under test.</param>
    /// <param name="expected">The diagnostic identifying the field.</param>
    /// <returns>The layout checks.</returns>
    [Test]
    [Arguments("short", "MZ")]
    [Arguments("dos", "MZ")]
    [Arguments("zero", "e_lfanew")]
    [Arguments("odd", "e_lfanew")]
    [Arguments("overflow", "e_lfanew")]
    [Arguments("truncated", "end of the file")]
    [Arguments("signature", "PE signature")]
    [Arguments("optional", "magic")]
    [Arguments("directories", "directory entry")]
    [Arguments("table", "end of the file")]
    public Task InvalidFieldsIdentifyTheHeader(string field, string expected) =>
        Gen.Select(Gen.Bool, Gen.Int[1, MaxPayloadBytes]).SampleAsync((plus, distance) => PeLayoutTests.VerifyHeaderAsync(plus, field, expected, distance), iter: 16);

    /// <summary>Checks that replacing RSA with ECDSA preserves the image digest for generated PE overlays.</summary>
    /// <returns>The generated re-signing checks.</returns>
    [Test]
    public Task ReplacementSignaturePreservesImageDigest() =>
        Gen.Select(Gen.Bool, Gen.Byte.Array[0, MaxPayloadBytes]).SampleAsync(
            PeSigningTests.VerifyReplacementSignatureAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Compares the optimized checksum with an independent scalar sum over generated images.</summary>
    [Test]
    public void ChecksumMatchesScalarSum() =>
        Gen.Byte.Array[0, MaxPayloadBytes].Sample(static bytes => PeChecksum.Finish(PeChecksum.Accumulate(bytes, 0), bytes.Length) == PeChecksumTests.ComputeScalarChecksum(bytes));

    /// <summary>Signs both PE32 and PE32+ images and validates the embedded PKCS#7 Authenticode signature, digest, and PE checksum.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task SignAsync_ProducesValidAuthenticodeSignatureAndChecksum() =>
        Gen.Select(Gen.Bool, Gen.Byte.Array[0, MaxPayloadBytes]).SampleAsync(
            PeSigningTests.VerifySignAsyncProducesValidAuthenticodeSignatureAndChecksumAsync,
            iter: SigningCases,
            threads: 1);
}
