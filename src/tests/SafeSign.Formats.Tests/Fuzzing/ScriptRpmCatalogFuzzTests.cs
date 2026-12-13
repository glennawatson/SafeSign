// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>Checks ScriptRpmCatalog behavior with generated signing inputs.</summary>
public sealed class ScriptRpmCatalogFuzzTests
{
    /// <summary>Maximum payload length for generated signing cases.</summary>
    private const int MaxPayloadBytes = 4097;

    /// <summary>Number of generated cases per operation that creates real keys and files.</summary>
    private const int SigningCases = 8;

    /// <summary>Checks that no payload bypasses mandatory digest algorithm validation.</summary>
    /// <returns>The metadata checks.</returns>
    [Test]
    public Task RpmDigestMetadataIsValidated() => Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(ScriptRpmCatalogTests.VerifyDigestMetadataAsync, iter: SigningCases);

    /// <summary>Checks rejection and atomicity for generated non-hexadecimal RPM digests.</summary>
    /// <returns>The generated package checks.</returns>
    [Test]
    public Task NonHexDigestNeverChangesTheRpm() =>
        Gen.Byte.Array[1, MaxPayloadBytes].SampleAsync(
            static async bytes =>
            {
                await ScriptRpmCatalogTests.VerifyRejectedRpmDigestAsync($"{Convert.ToHexString(bytes)}!");
                await ScriptRpmCatalogTests.VerifyRejectedRpmDigestAsync(Convert.ToHexString(bytes.AsSpan(0, Math.Min(bytes.Length, System.Security.Cryptography.SHA256.HashSizeInBytes - 1))));
            },
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>RpmFileSigner</c> signs SHA-256 file digests into IMA v2 <c>RPMSIGTAG_FILESIGNATURES</c> in the Signature Header while preserving the Main Header.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task RpmFileSigner_WritesImaV2FileSignaturesAndUpdatesSignatureHeaderDigests() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            ScriptRpmCatalogTests.VerifyRpmFileSignerWritesImaV2FileSignaturesAndUpdatesSignatureHeaderDigestsAsync,
            iter: SigningCases,
            threads: 1);
}
