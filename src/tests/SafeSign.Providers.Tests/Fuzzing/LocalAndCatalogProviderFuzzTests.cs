// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using CsCheck;
using SafeSign.Providers.Shared;
using SafeSign.Providers.Store;

namespace SafeSign.Providers.Tests.Fuzzing;

/// <summary>Checks LocalAndCatalogProvider behavior with generated signing inputs.</summary>
public sealed class LocalAndCatalogProviderFuzzTests
{
    /// <summary>Maximum payload length for generated signing cases.</summary>
    private const int MaxPayloadBytes = 4097;

    /// <summary>Number of generated cases per operation that creates real keys and files.</summary>
    private const int SigningCases = 8;

    /// <summary>Checks store key selection and signatures for generated certificate subjects and messages.</summary>
    /// <returns>The generated store checks.</returns>
    [Test]
    public Task StoreSelectsOnlyTheMatchingPrivateKey() =>
        Gen.Select(Gen.Byte.Array[1, 16], Gen.Byte.Array[0, MaxPayloadBytes]).SampleAsync(
            static (subject, payload) => StoreSelectionTests.VerifySelectionAsync(Convert.ToHexString(subject), payload),
            iter: SigningCases);

    /// <summary>Checks that DER preserves both unsigned integers, including leading zeros and high sign bits.</summary>
    [Test]
    public void DerIntegersMatchBothHalves() =>
        Gen.Byte.Array[1, MaxPayloadBytes].Sample(static bytes =>
        {
            byte[] signature = [.. bytes, .. bytes.Reverse()];
            var reader = new AsnReader(EcdsaSignatureEncoding.IeeeP1363ToDer(signature), AsnEncodingRules.DER);
            var pair = reader.ReadSequence();
            return pair.ReadInteger() == new BigInteger(bytes, isUnsigned: true, isBigEndian: true)
                && pair.ReadInteger() == new BigInteger(bytes, isUnsigned: true)
                && !pair.HasData && !reader.HasData;
        });

    /// <summary>Checks that a missing identity never falls back to another signing key in the read-only root store.</summary>
    /// <returns>The generated identity checks.</returns>
    [Test]
    public Task StoreDoesNotSignWithAnUnrelatedIdentity() =>
        Gen.Byte.Array[1, MaxPayloadBytes].SampleAsync(
            static async bytes =>
            {
                var identity = Convert.ToHexString(SHA256.HashData(bytes));
                var provider = X509StoreProvider.FromSettings(new(new() { ["thumbprint"] = identity, ["store-name"] = "Root", ["store-location"] = "LocalMachine" }, static _ => null));
                await Assert.That(provider.Name).IsEqualTo("store");
                _ = await Assert.ThrowsAsync<ProviderConfigurationException>(
                    async () => _ = await provider.SignDigestAsync(new(bytes, HashAlgorithmName.SHA256), CancellationToken.None));
            },
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>LocalCertificateProvider</c> signs with a PKCS #12 (<c>.pfx</c>) bundle containing a leaf and intermediate certificate.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task LocalCertificateProvider_SignsWithPkcs12BundleAndOrdersChain() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            LocalAndCatalogProviderTests.VerifyLocalCertificateProviderSignsWithPkcs12BundleAndOrdersChainAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>LocalCertificateProvider</c> signs with an ECDSA P-256 PEM certificate and separate PEM private key.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task LocalCertificateProvider_SignsWithSeparateEcdsaPemKeyAndProducesDerSignature() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            LocalAndCatalogProviderTests.VerifyLocalCertificateProviderSignsWithSeparateEcdsaPemKeyAndProducesDerSignatureAsync,
            iter: SigningCases,
            threads: 1);
}
