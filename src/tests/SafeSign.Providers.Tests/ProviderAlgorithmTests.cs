// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Security.Cryptography;
using SafeSign.Providers.Aws;
using SafeSign.Providers.Azure;
using SafeSign.Providers.AzureArtifactSigning;
using SafeSign.Providers.Csc;
using SafeSign.Providers.DigiCert;
using SafeSign.Providers.Fortanix;
using SafeSign.Providers.Google;
using SafeSign.Providers.Oracle;
using SafeSign.Providers.Shared;
using SafeSign.Providers.SignPath;
using SafeSign.Providers.SignServer;
using SafeSign.Providers.Vault;
using SafeSign.Providers.Venafi;

namespace SafeSign.Providers.Tests;

/// <summary>Verifies the wire identifiers used by providers for each supported key and digest pair.</summary>
public sealed class ProviderAlgorithmTests
{
    /// <summary>Checks SHA-2 identifiers against the distinct service contracts.</summary>
    /// <param name="bits">The digest size.</param>
    /// <param name="digestOid">The SHA-2 object identifier.</param>
    /// <param name="ecdsaOid">The ECDSA object identifier.</param>
    /// <param name="rsaOid">The RSA object identifier.</param>
    /// <returns>The algorithm checks.</returns>
    [Test]
    [Arguments("256", "2.16.840.1.101.3.4.2.1", "1.2.840.10045.4.3.2", "1.2.840.113549.1.1.11")]
    [Arguments("384", "2.16.840.1.101.3.4.2.2", "1.2.840.10045.4.3.3", "1.2.840.113549.1.1.12")]
    [Arguments("512", "2.16.840.1.101.3.4.2.3", "1.2.840.10045.4.3.4", "1.2.840.113549.1.1.13")]
    public Task ServicesIdentifyTheSelectedAlgorithm(string bits, string digestOid, string ecdsaOid, string rsaOid) =>
        VerifyIdentifiersAsync(bits, digestOid, ecdsaOid, rsaOid, "abc"u8.ToArray());

    /// <summary>Checks that an unsupported hash is refused before a service is contacted.</summary>
    [Test]
    public void UnsupportedAlgorithmsAreNotSent() => VerifyUnsupported("unsupported");

    /// <summary>Checks the wire identifiers and that the message digest is encoded into the correct DTO field.</summary>
    /// <param name="bits">The selected hash size in bits.</param>
    /// <param name="digestOid">The RFC digest object identifier.</param>
    /// <param name="ecdsaOid">The EC signature object identifier.</param>
    /// <param name="rsaOid">The RSA signature object identifier.</param>
    /// <param name="message">The bytes to digest.</param>
    /// <returns>The wire format checks.</returns>
    internal static async Task VerifyIdentifiersAsync(string bits, string digestOid, string ecdsaOid, string rsaOid, byte[] message)
    {
        var hash = new HashAlgorithmName($"SHA{bits}");
        await Assert.That(SignPathProvider.HashOid(hash)).IsEqualTo(digestOid);
        await Assert.That(FortanixDsmProvider.HashAlg(hash)).IsEqualTo(hash.Name);
        await Assert.That(CscProvider.SignAlgoOid(PublicKeyKind.Rsa, hash)).IsEqualTo(rsaOid);
        await Assert.That(CscProvider.SignAlgoOid(PublicKeyKind.Ecdsa, hash)).IsEqualTo(ecdsaOid);
        await Assert.That(AzureKeyVaultRequests.Algorithm(PublicKeyKind.Rsa, hash)).IsEqualTo($"RS{bits}");
        await Assert.That(AzureArtifactSigningRequests.Algorithm(PublicKeyKind.Rsa, hash)).IsEqualTo($"RS{bits}");
        await Assert.That(AzureKeyVaultRequests.Algorithm(PublicKeyKind.Ecdsa, hash)).IsEqualTo($"ES{bits}");
        await Assert.That(AzureArtifactSigningRequests.Algorithm(PublicKeyKind.Ecdsa, hash)).IsEqualTo($"ES{bits}");
        await Assert.That(AwsKmsRequests.SigningAlgorithm(PublicKeyKind.Rsa, hash)).IsEqualTo($"RSASSA_PKCS1_V1_5_SHA_{bits}");
        await Assert.That(AwsKmsRequests.SigningAlgorithm(PublicKeyKind.Ecdsa, hash)).IsEqualTo($"ECDSA_SHA_{bits}");
        await Assert.That(DigiCertKeyLockerProvider.Algorithm(PublicKeyKind.Rsa, hash)).IsEqualTo($"SHA{bits}withRSA");
        await Assert.That(DigiCertKeyLockerProvider.Algorithm(PublicKeyKind.Ecdsa, hash)).IsEqualTo($"SHA{bits}withECDSA");

        await Assert.That(OracleKmsRequests.MapAlgorithm(PublicKeyKind.Rsa, hash)).IsEqualTo($"SHA_{bits}_RSA_PKCS_V1_5");
        await Assert.That(OracleKmsRequests.MapAlgorithm(PublicKeyKind.Ecdsa, hash)).IsEqualTo($"ECDSA_SHA_{bits}");
        await Assert.That(SignServerRequests.MapDigestAlgorithm(hash)).IsEqualTo($"SHA-{bits}");
        await Assert.That(VaultRequests.MapHashAlgorithm(hash)).IsEqualTo($"sha2-{bits}");
        var digest = CryptographicOperations.HashData(hash, message);
        var expected = Convert.ToBase64String(digest);
        var value = GoogleKmsRequests.Digest(digest, hash);
        await Assert.That(value.Sha256).IsEqualTo(bits == "256" ? expected : null);
        await Assert.That(value.Sha384).IsEqualTo(bits == "384" ? expected : null);
        await Assert.That(value.Sha512).IsEqualTo(bits == "512" ? expected : null);
        var info = new AsnReader(VenafiProvider.EncodeRsaDigestInfo(digest, hash), AsnEncodingRules.DER).ReadSequence();
        var identifier = info.ReadSequence();
        await Assert.That(identifier.ReadObjectIdentifier()).IsEqualTo(digestOid);
        identifier.ReadNull();
        identifier.ThrowIfNotEmpty();
        await Assert.That(CryptographicOperations.FixedTimeEquals(info.ReadOctetString(), digest)).IsTrue();
        info.ThrowIfNotEmpty();
    }

    /// <summary>Checks all providers reject the unrecognized digest.</summary>
    /// <param name="name">The unsupported algorithm name.</param>
    internal static void VerifyUnsupported(string name)
    {
        var hash = new HashAlgorithmName(name);
        _ = Assert.Throws<NotSupportedException>(() => SignPathProvider.HashOid(hash));
        _ = Assert.Throws<NotSupportedException>(() => FortanixDsmProvider.HashAlg(hash));
        _ = Assert.Throws<NotSupportedException>(() => CscProvider.SignAlgoOid(PublicKeyKind.Rsa, hash));
        _ = Assert.Throws<NotSupportedException>(() => AwsKmsRequests.SigningAlgorithm(PublicKeyKind.Rsa, hash));
        _ = Assert.Throws<NotSupportedException>(() => DigiCertKeyLockerProvider.Algorithm(PublicKeyKind.Rsa, hash));
        _ = Assert.Throws<NotSupportedException>(() => AzureKeyVaultRequests.Algorithm(PublicKeyKind.Rsa, hash));
        _ = Assert.Throws<NotSupportedException>(() => AzureArtifactSigningRequests.Algorithm(PublicKeyKind.Rsa, hash));
        _ = Assert.Throws<NotSupportedException>(() => GoogleKmsRequests.Digest([], hash));
        _ = Assert.Throws<NotSupportedException>(() => OracleKmsRequests.MapAlgorithm(PublicKeyKind.Ecdsa, hash));
        _ = Assert.Throws<NotSupportedException>(() => SignServerRequests.MapDigestAlgorithm(hash));
        _ = Assert.Throws<NotSupportedException>(() => VaultRequests.MapHashAlgorithm(hash));
        _ = Assert.Throws<NotSupportedException>(() => VenafiProvider.EncodeRsaDigestInfo([], hash));
    }
}
