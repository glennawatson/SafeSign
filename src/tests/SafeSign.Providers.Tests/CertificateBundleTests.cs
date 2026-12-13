// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SafeSign.Providers.Shared;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Providers.Tests;

/// <summary>Checks certificate selection from binary and PEM-wrapped CMS bundles.</summary>
public sealed class CertificateBundleTests
{
    /// <summary>The CMS content type for a certificate bundle.</summary>
    private const string SignedData = "1.2.840.113549.1.7.2";

    /// <summary>The CMS data content type.</summary>
    private const string Data = "1.2.840.113549.1.7.1";

    /// <summary>Verifies that DER and PEM wrappers select the same X.509 certificate and skip other choices.</summary>
    /// <param name="pem">Whether to wrap the bundle and an unrelated block in PEM.</param>
    /// <returns>The certificate checks.</returns>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public Task ReadsOnlyCertificates(bool pem) => VerifyBundleAsync(pem, "Bundle test");

    /// <summary>Checks the two fixed-width integers required for an ECDSA signature.</summary>
    /// <returns>The DER integer checks.</returns>
    [Test]
    public Task EcdsaComponentsAreUnsigned() => VerifyComponentWidthsAsync([0, byte.MaxValue]);

    /// <summary>Checks the diagnostics for an empty list and a cycle with no end-entity certificate.</summary>
    /// <returns>The chain selection checks.</returns>
    [Test]
    public Task ChainsRequireALeaf() => VerifyChainWithoutLeafAsync("local");

    /// <summary>Checks both possible endings of a bundle that omits its optional certificate set.</summary>
    /// <param name="includeSignerSet">Whether the next tag is the signer info set rather than end of input.</param>
    /// <returns>The empty bundle checks.</returns>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task AbsentCertificateSetIsEmpty(bool includeSignerSet)
    {
        var valid = Pkcs7CertificateReader.TryRead(WriteBundle(null, includeSignerSet), out var certificates);
        await Assert.That(valid).IsTrue();
        await Assert.That(certificates).IsEmpty();
    }

    /// <summary>Distinguishes invalid ASN.1 and non-SignedData from a recognized empty bundle.</summary>
    /// <returns>The rejection checks.</returns>
    [Test]
    public async Task UnrecognizedContentIsNotABundle()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(Data);
        }

        await Assert.That(Pkcs7CertificateReader.TryRead(writer.Encode(), out var wrongType)).IsFalse();
        await Assert.That(wrongType).IsEmpty();
        await Assert.That(Pkcs7CertificateReader.TryRead(ReadOnlyMemory<byte>.Empty, out var malformed)).IsFalse();
        await Assert.That(malformed).IsEmpty();
    }

    /// <summary>Issues two certificates to each other and verifies that neither is mistaken for a leaf.</summary>
    /// <param name="source">A unique batch identifier.</param>
    /// <returns>The chain selection checks.</returns>
    internal static async Task VerifyChainWithoutLeafAsync(string source)
    {
        using var agreement = EphemeralSigningKeys.CreateKeyAgreementCertificate(Encoding.UTF8.GetBytes(source));
        var unsupported = Assert.Throws<NotSupportedException>(() => PublicKeyKinds.Of(agreement));
        await Assert.That(unsupported!.Message).Contains(agreement.GetKeyAlgorithm());
        var empty = Assert.Throws<ProviderConfigurationException>(() => CertificateChainOrder.Arrange([], source));
        await Assert.That(empty!.Message).Contains(source);
        await Assert.That(empty.Message).Contains("No certificates");
        using var firstKey = EphemeralSigningKeys.CreateP256();
        using var secondKey = EphemeralSigningKeys.CreateP256();
        var first = new CertificateRequest($"CN=first-{source}", firstKey, HashAlgorithmName.SHA256);
        var second = new CertificateRequest($"CN=second-{source}", secondKey, HashAlgorithmName.SHA256);
        var now = TimeProvider.System.GetUtcNow();
        using var firstCert = first.Create(second.SubjectName, X509SignatureGenerator.CreateForECDsa(secondKey), now, now.AddDays(1), [1]);
        using var secondCert = second.Create(first.SubjectName, X509SignatureGenerator.CreateForECDsa(firstKey), now, now.AddDays(1), [1]);
        var missingLeaf = Assert.Throws<ProviderConfigurationException>(() => CertificateChainOrder.Arrange([firstCert, secondCert], source));
        await Assert.That(missingLeaf!.Message).Contains(source);
        await Assert.That(missingLeaf.Message).Contains("No end-entity certificate");
    }

    /// <summary>Checks variable-width P1363 inputs against independently decoded ASN.1 integers.</summary>
    /// <param name="component">The unsigned big-endian integer in the second slot.</param>
    /// <returns>The integer checks.</returns>
    internal static async Task VerifyComponentWidthsAsync(byte[] component)
    {
        var zero = new byte[component.Length];
        byte[] pair = [.. zero, .. component];
        var der = EcdsaSignatureEncoding.IeeeP1363ToDer(pair);
        var parsed = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        await Assert.That(parsed.ReadInteger()).IsEqualTo(System.Numerics.BigInteger.Zero);
        await Assert.That(parsed.ReadInteger()).IsEqualTo(new(component, isUnsigned: true, isBigEndian: true));
        parsed.ThrowIfNotEmpty();
        _ = Assert.Throws<CryptographicException>(static () => EcdsaSignatureEncoding.IeeeP1363ToDer([]));
        _ = Assert.Throws<CryptographicException>(() => EcdsaSignatureEncoding.IeeeP1363ToDer(pair.AsSpan(1)));
    }

    /// <summary>Verifies that the selected X.509 certificate retains its original identity.</summary>
    /// <param name="pem">Whether to wrap the certificate set in PEM.</param>
    /// <param name="name">The leaf certificate common name.</param>
    /// <returns>The bundle checks.</returns>
    internal static async Task VerifyBundleAsync(bool pem, string name)
    {
        using var key = EphemeralSigningKeys.CreateP256();
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        var now = TimeProvider.System.GetUtcNow();
        using var expected = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var bundle = WriteBundle(expected, includeSignerSet: true);
        var bytes = pem
            ? Encoding.ASCII.GetBytes($"{PemEncoding.WriteString("UNKNOWN", [])}\n{PemEncoding.WriteString("PKCS7", [0])}\n{PemEncoding.WriteString("PKCS7", bundle)}")
            : bundle;

        var certificates = CertificateFile.Read(bytes);
        try
        {
            await Assert.That(certificates.Count).IsEqualTo(1);
            await Assert.That(certificates[0].Thumbprint).IsEqualTo(expected.Thumbprint);
            await Assert.That(certificates[0].HasPrivateKey).IsFalse();
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    /// <summary>Writes SignedData with optional certificates and signerInfos.</summary>
    /// <param name="certificate">The public certificate to include.</param>
    /// <param name="includeSignerSet">Whether to append an empty signerInfos set.</param>
    /// <returns>The encoded bundle.</returns>
    internal static byte[] WriteBundle(X509Certificate2? certificate, bool includeSignerSet)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        var context = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier(SignedData);
            using (writer.PushSequence(context))
            using (writer.PushSequence())
            {
                writer.WriteInteger(1);
                writer.PushSetOf().Dispose();
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(Data);
                }

                if (certificate is not null)
                {
                    using (writer.PushSetOf(context))
                    {
                        writer.WriteEncodedValue(certificate.RawDataMemory.Span);
                        writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)).Dispose();
                    }
                }

                if (includeSignerSet)
                {
                    writer.PushSetOf().Dispose();
                }
            }
        }

        return writer.Encode();
    }
}
