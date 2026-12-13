// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SafeSign.Providers.Local;
using SafeSign.Providers.Shared;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Providers.Tests;

/// <summary>Verifies key loading through the local signing provider's public entry point.</summary>
public sealed class LocalPemSigningTests
{
    /// <summary>Checks that clear and encrypted inline private keys sign with the advertised certificate.</summary>
    /// <param name="rsa">Whether the key is RSA rather than ECDSA.</param>
    /// <param name="encrypted">Whether the private key is encrypted.</param>
    /// <returns>The key and signature checks.</returns>
    [Test]
    [Arguments(true, true)]
    [Arguments(false, true)]
    [Arguments(true, false)]
    [Arguments(false, false)]
    public Task InlinePrivateKeySignsDigest(bool rsa, bool encrypted) => VerifyInlineKeyAsync(rsa, encrypted, "sample"u8.ToArray());

    /// <summary>Distinguishes a missing certificate, a missing key and a public-only PKCS #12 file.</summary>
    /// <returns>The configuration checks.</returns>
    [Test]
    public Task MissingKeyProducesAConfigurationError() => VerifyMissingKeyAsync("public");

    /// <summary>Checks a signature with the public key from the original fixture.</summary>
    /// <param name="rsa">Whether to sign using RSA.</param>
    /// <param name="encrypted">Whether to protect the private key with a password.</param>
    /// <param name="payload">The bytes to sign.</param>
    /// <returns>The signature checks.</returns>
    internal static async Task VerifyInlineKeyAsync(bool rsa, bool encrypted, byte[] payload)
    {
        const int iterationCount = 1000;
        const int markerLength = 32;
        var token = CancellationToken.None;
        using AsymmetricAlgorithm key = rsa ? EphemeralSigningKeys.CreateRsa() : EphemeralSigningKeys.CreateP256();
        var request = key is RSA rsaKey
            ? new CertificateRequest("CN=Local", rsaKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=Local", (ECDsa)key, HashAlgorithmName.SHA256);
        var now = TimeProvider.System.GetUtcNow();
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var password = encrypted ? RandomNumberGenerator.GetHexString(markerLength) : null;
        var privatePem = encrypted
            ? key.ExportEncryptedPkcs8PrivateKeyPem(password.AsSpan(), new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterationCount))
            : key.ExportPkcs8PrivateKeyPem();
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(dir.FullName, "signer.pem");
            await File.WriteAllTextAsync(path, $"{certificate.ExportCertificatePem()}\n{privatePem}", token);
            var provider = new LocalCertificateProvider(new(path, password));
            var signing = await provider.GetCertificateAsync(token);
            using var leaf = signing.Certificate;
            await Assert.That(leaf.Thumbprint).IsEqualTo(certificate.Thumbprint);
            await Assert.That(leaf.HasPrivateKey).IsTrue();
            var hash = SHA256.HashData(payload);
            var signed = await provider.SignDigestAsync(new(hash, HashAlgorithmName.SHA256), token);
            var valid = key is RSA verifier
                ? verifier.VerifyHash(hash, signed, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                : ((ECDsa)key).VerifyHash(hash, signed, DSASignatureFormat.Rfc3279DerSequence);
            await Assert.That(valid).IsTrue();
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    /// <summary>Checks that missing key material is reported against the correct input file.</summary>
    /// <param name="name">The public certificate file stem.</param>
    /// <returns>The configuration checks.</returns>
    internal static async Task VerifyMissingKeyAsync(string name)
    {
        var token = CancellationToken.None;
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var certificatePath = Path.Combine(dir.FullName, $"{name}.pfx");
            var keyPath = Path.Combine(dir.FullName, "absent.pem");
            var absent = Assert.Throws<ProviderConfigurationException>(() => CertificateFile.Load(certificatePath));
            await Assert.That(absent!.Message).Contains(certificatePath);
            var provider = new LocalCertificateProvider(new(certificatePath));
            var missing = await Assert.ThrowsAsync<ProviderConfigurationException>(async () => _ = await provider.GetCertificateAsync(token));
            await Assert.That(missing!.Message).Contains(certificatePath);

            using var key = EphemeralSigningKeys.CreateP256();
            var request = new CertificateRequest("CN=Public", key, HashAlgorithmName.SHA256);
            var now = TimeProvider.System.GetUtcNow();
            using var signer = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
            using var publicOnly = X509CertificateLoader.LoadCertificate(signer.RawDataMemory.Span);
            await File.WriteAllBytesAsync(certificatePath, publicOnly.Export(X509ContentType.Pkcs12), token);
            var noPrivateKey = await Assert.ThrowsAsync<ProviderConfigurationException>(async () => _ = await provider.GetCertificateAsync(token));
            await Assert.That(noPrivateKey!.Message).Contains("does not contain a private key");
            var separate = new LocalCertificateProvider(new(certificatePath, KeyFile: keyPath));
            var noKeyFile = await Assert.ThrowsAsync<ProviderConfigurationException>(async () => _ = await separate.GetCertificateAsync(token));
            await Assert.That(noKeyFile!.Message).Contains(keyPath);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }
}
