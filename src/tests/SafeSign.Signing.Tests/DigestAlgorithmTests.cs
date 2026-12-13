// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Security.Cryptography;
using SafeSign.Signing.Cms;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Signing.Tests;

/// <summary>Checks the algorithm identifiers a verifier reads from the signed file.</summary>
public sealed class DigestAlgorithmTests
{
    /// <summary>Checks the CLI spelling, digest length, and DER identifiers against the SHA-2 assignments.</summary>
    /// <param name="name">The CLI spelling of the digest algorithm.</param>
    /// <param name="oid">The digest object identifier.</param>
    /// <param name="ecdsaOid">The ECDSA signature object identifier.</param>
    /// <param name="length">The digest size in bytes.</param>
    /// <returns>The identifier checks.</returns>
    [Test]
    [Arguments("sha-256", "2.16.840.1.101.3.4.2.1", "1.2.840.10045.4.3.2", 32)]
    [Arguments("sHa-384", "2.16.840.1.101.3.4.2.2", "1.2.840.10045.4.3.3", 48)]
    [Arguments("SHA512", "2.16.840.1.101.3.4.2.3", "1.2.840.10045.4.3.4", 64)]
    public async Task Sha2Identifiers(string name, string oid, string ecdsaOid, int length)
    {
        var hash = DigestAlgorithms.Parse(name);
        await Assert.That(DigestAlgorithms.Length(hash)).IsEqualTo(length);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        DigestAlgorithms.WriteIdentifier(writer, hash);
        var digest = new AsnReader(writer.Encode(), AsnEncodingRules.DER).ReadSequence();
        await Assert.That(digest.ReadObjectIdentifier()).IsEqualTo(oid);
        digest.ReadNull();
        digest.ThrowIfNotEmpty();

        using var provider = new TestEcdsaSigningProvider();
        writer.Reset();
        SignatureAlgorithms.WriteIdentifier(writer, provider.Certificate, hash);
        var signature = new AsnReader(writer.Encode(), AsnEncodingRules.DER).ReadSequence();
        await Assert.That(signature.ReadObjectIdentifier()).IsEqualTo(ecdsaOid);
        signature.ThrowIfNotEmpty();
    }

    /// <summary>Checks that unsupported hashes are rejected instead of defaulting to SHA-256.</summary>
    [Test]
    public void UnknownDigestIsRejected()
    {
        var unknown = new HashAlgorithmName("unsupported");
        _ = Assert.Throws<NotSupportedException>(() => DigestAlgorithms.Parse(unknown.Name!));
        _ = Assert.Throws<NotSupportedException>(() => DigestAlgorithms.Length(unknown));
        _ = Assert.Throws<NotSupportedException>(() => DigestAlgorithms.Oid(unknown));
    }

    /// <summary>Checks that key agreement certificates cannot identify or verify a signature.</summary>
    /// <returns>The key algorithm checks.</returns>
    [Test]
    public Task AgreementKeyCannotSign() => VerifyAgreementKeyAsync([1], "example"u8.ToArray());

    /// <summary>Checks that the default generated timestamp client retains the full endpoint and selected digest.</summary>
    /// <returns>The configuration checks.</returns>
    [Test]
    public async Task TimestampClientKeepsAuthorityPath()
    {
        var endpoint = new Uri("https://time.invalid:8000/stamp?policy=test");
        var settings = new TimestampSettings(endpoint, HashAlgorithmName.SHA384);
        await Assert.That(settings.Authority).IsEqualTo(endpoint);
        await Assert.That(settings.DigestAlgorithm).IsEqualTo(HashAlgorithmName.SHA384);
        await Assert.That(settings.Api).IsNotNull();
    }

    /// <summary>Checks both the CMS identifier encoder and signature verifier for a non-signing key.</summary>
    /// <param name="serial">The certificate serial.</param>
    /// <param name="signature">The candidate signature.</param>
    /// <returns>The key checks.</returns>
    internal static async Task VerifyAgreementKeyAsync(byte[] serial, byte[] signature)
    {
        using var certificate = EphemeralSigningKeys.CreateKeyAgreementCertificate(serial);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        var error = Assert.Throws<NotSupportedException>(() => SignatureAlgorithms.WriteIdentifier(writer, certificate, HashAlgorithmName.SHA256));
        await Assert.That(error!.Message).Contains("use RSA or ECDSA");
        await Assert.That(SignatureAlgorithms.Verify(certificate, SHA256.HashData(signature), signature, HashAlgorithmName.SHA256)).IsFalse();
    }
}
