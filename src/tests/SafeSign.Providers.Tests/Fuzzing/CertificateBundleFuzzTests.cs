// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Numerics;
using CsCheck;
using SafeSign.Providers.Shared;

namespace SafeSign.Providers.Tests.Fuzzing;

/// <summary>Checks certificate selection and ECDSA wire encoding against independently decoded values.</summary>
public sealed class CertificateBundleFuzzTests
{
    /// <summary>The number of certificate fixtures created per encoding.</summary>
    private const int CertificateCases = 12;

    /// <summary>Checks cycle rejection with generated pairs of related issuer names.</summary>
    /// <returns>The chain checks.</returns>
    [Test]
    public Task CyclesHaveNoLeaf() =>
        Gen.Byte.Array[1, 16].SampleAsync(static bytes => CertificateBundleTests.VerifyChainWithoutLeafAsync(Convert.ToHexString(bytes)), iter: CertificateCases);

    /// <summary>Checks component padding and refusal of signatures without two equally sized integers.</summary>
    /// <returns>The generated encoding checks.</returns>
    [Test]
    public Task EcdsaComponentsMustHaveEqualWidths() =>
        Gen.Byte.Array[1, 64].SampleAsync(CertificateBundleTests.VerifyComponentWidthsAsync, iter: 32);

    /// <summary>Distinguishes an empty certificate set from a non-SignedData content type.</summary>
    [Test]
    public void CertificateSetIsOptionalOnlyInSignedData() =>
        Gen.Select(Gen.Bool, Gen.UInt).Sample(static (signers, component) =>
        {
            var empty = CertificateBundleTests.WriteBundle(null, signers);
            var wrong = new AsnWriter(AsnEncodingRules.DER);
            using (wrong.PushSequence())
            {
                wrong.WriteObjectIdentifier($"1.3.6.1.4.1.{component}");
            }

            return Pkcs7CertificateReader.TryRead(empty, out var set) && set.Count == 0
                && !Pkcs7CertificateReader.TryRead(wrong.Encode(), out var unsupported) && unsupported.Count == 0;
        });

    /// <summary>Checks private key import and verifies the signature over generated messages.</summary>
    /// <param name="rsa">Whether to use RSA instead of ECDSA.</param>
    /// <param name="encrypted">Whether to use encrypted PKCS #8.</param>
    /// <returns>The key import checks.</returns>
    [Test]
    [Arguments(false, true)]
    [Arguments(false, false)]
    [Arguments(true, true)]
    [Arguments(true, false)]
    public Task InlineKeysSignTheGeneratedMessage(bool rsa, bool encrypted) =>
        Gen.Byte.Array[0, 256].SampleAsync(bytes => LocalPemSigningTests.VerifyInlineKeyAsync(rsa, encrypted, bytes), iter: 4, threads: 1);

    /// <summary>Checks that a missing or public-only file reports the selected path.</summary>
    /// <returns>The configuration checks.</returns>
    [Test]
    public Task MissingKeysIdentifyTheSelectedPath() =>
        Gen.Byte.Array[1, 16].SampleAsync(static bytes => LocalPemSigningTests.VerifyMissingKeyAsync(Convert.ToHexString(bytes)), iter: CertificateCases);

    /// <summary>Checks that the encoded bundle returns the public certificate with the generated subject.</summary>
    /// <param name="pem">Whether the CMS bundle is PEM-wrapped.</param>
    /// <returns>The generated bundle checks.</returns>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public Task CertificateIdentitySurvivesEncoding(bool pem) =>
        Gen.Byte.Array[1, 20].SampleAsync(bytes => CertificateBundleTests.VerifyBundleAsync(pem, Convert.ToHexString(bytes)), iter: CertificateCases, threads: 1);

    /// <summary>Decodes the DER pair to check padding and unsigned integer values of generated P1363 components.</summary>
    [Test]
    public void DerIntegersMatchUnsignedComponents() =>
        Gen.Select(Gen.Byte.Array[1, 64], Gen.Byte, Gen.Bool).Sample(static (bytes, fill, zeroFirst) =>
        {
            var component = bytes.AsSpan().ToArray();
            var other = new byte[component.Length];
            Array.Fill(other, fill);
            if (zeroFirst)
            {
                component[0] = 0;
                other[0] = 0;
            }

            var result = EcdsaSignatureEncoding.IeeeP1363ToDer([.. component, .. other]);
            var reader = new AsnReader(result, AsnEncodingRules.DER).ReadSequence();
            var first = reader.ReadInteger();
            var second = reader.ReadInteger();
            return !reader.HasData && first == new BigInteger(component, isUnsigned: true, isBigEndian: true) && second == new BigInteger(other, isUnsigned: true, isBigEndian: true);
        });
}
