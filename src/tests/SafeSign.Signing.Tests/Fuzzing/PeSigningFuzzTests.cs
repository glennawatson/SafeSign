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
