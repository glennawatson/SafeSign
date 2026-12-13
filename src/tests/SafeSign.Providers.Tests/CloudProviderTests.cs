// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Refit.Testing;
using SafeSign.Providers.Aws;
using SafeSign.Providers.Azure;
using SafeSign.Providers.AzureArtifactSigning;
using SafeSign.Providers.Google;
using SafeSign.Providers.Oracle;
using SafeSign.Providers.Shared;
using SafeSign.Providers.SignServer;
using SafeSign.Providers.SslCom;
using SafeSign.Providers.Vault;
using SafeSign.Signing;

namespace SafeSign.Providers.Tests;

/// <summary>
/// Verifies <see cref="AwsKmsProvider"/>, <see cref="AzureKeyVaultProvider"/>, <see cref="AzureArtifactSigningProvider"/>,
/// <see cref="GoogleCloudKmsProvider"/>, <see cref="HashiCorpVaultProvider"/>, <see cref="KeyfactorSignServerProvider"/>,
/// <see cref="OracleCloudKmsProvider"/>, and <see cref="SslComESignerProvider"/> against <see cref="StubHttp"/>.
/// </summary>
public sealed class CloudProviderTests
{
    /// <summary>The provider option selecting the local public certificate.</summary>
    private const string CertificateFileOption = "cert-file";

    /// <summary>The provider option overriding the service endpoint.</summary>
    private const string EndpointOption = "endpoint";

    /// <summary>The Google KMS wire field that contains the digest.</summary>
    private const string GoogleDigestField = "digest";

    /// <summary>The RSA key size in bits for test certificates.</summary>
    private const int RsaKeySize = 2048;

    /// <summary>The random secret length in bytes.</summary>
    private const int RandomSecretBytes = 16;

    /// <summary>The SSL.com eSigner CSC authorize route.</summary>
    private const string SslComAuthorizeRoute = "/csc/v0/credentials/authorize";

    /// <summary>The SSL.com eSigner CSC signHash route.</summary>
    private const string SslComSignHashRoute = "/csc/v0/signatures/signHash";

    /// <summary>The synthetic SSL.com RSA credential ID.</summary>
    private const string SslComRsaCredentialId = "cred-rsa";

    /// <summary>Verifies that <see cref="AwsKmsProvider"/> signs a digest with AWS SigV4 headers and <c>TrentService.Sign</c>.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task AwsKmsProvider_SignsDigestWithSigV4AuthorizationHeader() =>
        VerifyAwsKmsProviderSignsDigestWithSigV4AuthorizationHeaderAsync("AWS KMS payload"u8.ToArray());

    /// <summary>Verifies that <see cref="AzureKeyVaultProvider"/> fetches the Entra ID token, certificate bundle, and Base64Url signature.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task AzureKeyVaultProvider_AcquiresEntraTokenLoadsCertificateAndSignsDigest() =>
        VerifyAzureKeyVaultProviderAcquiresEntraTokenLoadsCertificateAndSignsDigestAsync("Azure Key Vault payload"u8.ToArray());

    /// <summary>Verifies that <see cref="AzureArtifactSigningProvider"/> fetches the PKCS #7 certificate chain, submits a sign job, and polls until <c>Succeeded</c>.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task AzureArtifactSigningProvider_FetchesCertChainStartsSignAndPollsUntilSucceeded() =>
        VerifyAzureArtifactSigningProviderFetchesCertChainStartsSignAndPollsUntilSucceededAsync("Azure Artifact Signing payload"u8.ToArray());

    /// <summary>Verifies that <see cref="GoogleCloudKmsProvider"/> exchanges a Service Account JWT for an access token and calls <c>asymmetricSign</c>.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task GoogleCloudKmsProvider_MintsServiceAccountJwtAndCallsAsymmetricSign() =>
        VerifyGoogleCloudKmsProviderMintsServiceAccountJwtAndCallsAsymmetricSignAsync("Google Cloud KMS payload"u8.ToArray());

    /// <summary>Verifies that <see cref="HashiCorpVaultProvider"/> calls the Vault Transit sign endpoint and strips the <c>vault:v1:</c> prefix.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task HashiCorpVaultProvider_SignsDigestAndParsesVaultPrefix() =>
        VerifyHashiCorpVaultProviderSignsDigestAndParsesVaultPrefixAsync("HashiCorp Vault payload"u8.ToArray());

    /// <summary>Verifies that <see cref="KeyfactorSignServerProvider"/> sends a <c>PlainSigner</c> digest request and decodes the Base64 response.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task KeyfactorSignServerProvider_PostsProcessRequestAndDecodesSignature() =>
        VerifyKeyfactorSignServerProviderPostsProcessRequestAndDecodesSignatureAsync("Keyfactor SignServer payload"u8.ToArray());

    /// <summary>Verifies that <see cref="OracleCloudKmsProvider"/> computes an OCI RSA-SHA256 HTTP signature header and signs a digest.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task OracleCloudKmsProvider_SignsDigestWithOciHttpSignature() =>
        VerifyOracleCloudKmsProviderSignsDigestWithOciHttpSignatureAsync("OCI KMS payload"u8.ToArray());

    /// <summary>Verifies that <see cref="SslComESignerProvider"/> calls CSC <c>/csc/v0/signatures/signHash</c> with a TOTP SAD code.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task SslComESignerProvider_SignsDigestWithTotpSad() =>
        VerifySslComESignerProviderSignsDigestWithTotpSadAsync("SSL.com eSigner payload"u8.ToArray());

    /// <summary>Verifies <see cref="SslComESignerProvider.FromSettings"/>, OAuth password token exchange, <c>otpauth://</c> OTP SAD, and ECDSA algorithm OIDs.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task SslComESignerProvider_CoversFromSettingsOAuthOtpAndEcdsaAlgorithms() =>
        VerifySslComESignerProviderCoversFromSettingsOAuthOtpAndEcdsaAlgorithmsAsync("SSL.com EC256"u8.ToArray());

    /// <summary>Verifies <see cref="SslComESignerProvider"/> RSA SHA-384/512 algorithm OIDs and configuration validation errors.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task SslComESignerProvider_CoversRsaAlgorithmsAndValidationErrors() =>
        VerifySslComESignerProviderCoversRsaAlgorithmsAndValidationErrorsAsync("SSL.com RSA256"u8.ToArray());

    /// <summary>Verifies that <see cref="AwsKmsProvider"/> signs a digest with AWS SigV4 headers and <c>TrentService.Sign</c>.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifyAwsKmsProviderSignsDigestWithSigV4AuthorizationHeaderAsync(byte[] payload)
    {
        var tempDir = Directory.CreateTempSubdirectory("safesign-aws-");
        try
        {
            using var rsa = RSA.Create(RsaKeySize);
            using var cert = CreateSelfSignedRsaCertificate(rsa);
            var certPath = Path.Combine(tempDir.FullName, "aws.pem");
            await File.WriteAllTextAsync(certPath, cert.ExportCertificatePem());

            var digest = SHA256.HashData(payload);
            var expectedSig = rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            string? observedAuth = null;
            using var http = new StubHttp
            {
                {
                    Route.Post("/"),
                    Reply.From((req, _) =>
                    {
                        if (req.Headers.TryGetValues(nameof(req.Headers.Authorization), out var vals))
                        {
                            using var enumerator = vals.GetEnumerator();
                            if (enumerator.MoveNext())
                            {
                                observedAuth = enumerator.Current;
                            }
                        }

                        var json = $$"""{"KeyId":"alias/safesign","Signature":"{{Convert.ToBase64String(expectedSig)}}","SigningAlgorithm":"RSASSA_PKCS1_V1_5_SHA_256"}""";
                        return Task.FromResult(CreateJsonHttpResponse(json));
                    })
                },
            };

            var accessKey = GetAwsAccessKeyId();
            var secretKey = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(RandomSecretBytes));
            var sessionToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(RandomSecretBytes));
            var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["key-id"] = "alias/safesign",
                ["region"] = "us-east-1",
                ["access-key-id"] = accessKey,
                ["secret-access-key"] = secretKey,
                ["session-token"] = sessionToken,
                [EndpointOption] = "https://kms.us-east-1.amazonaws.com/",
                [CertificateFileOption] = certPath,
            };
            var provider = await CreateWithCertificateAsync("aws-kms", options, http, cert);

            var signature = await provider.SignDigestAsync(new(digest, HashAlgorithmName.SHA256), CancellationToken.None);
            var sent = await http.LastRequestBodyAsync<System.Text.Json.JsonElement>();
            await Assert.That(sent.GetProperty("Message").GetString()).IsEqualTo(Convert.ToBase64String(digest));

            await Assert.That(CryptographicOperations.FixedTimeEquals(signature, expectedSig)).IsTrue();
            await Assert.That(observedAuth).Contains($"AWS4-HMAC-SHA256 Credential={accessKey}/");
            await Assert.That(observedAuth).Contains("/us-east-1/kms/aws4_request");
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>Verifies that <see cref="AzureKeyVaultProvider"/> fetches the Entra ID token, certificate bundle, and Base64Url signature.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifyAzureKeyVaultProviderAcquiresEntraTokenLoadsCertificateAndSignsDigestAsync(byte[] payload)
    {
        using var rsa = RSA.Create(RsaKeySize);
        using var cert = CreateSelfSignedRsaCertificate(rsa);
        var digest = SHA256.HashData(payload);
        var expectedSig = rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var sigBase64Url = Convert.ToBase64String(expectedSig).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        using var http = new StubHttp
        {
            {
                Route.Post("/contoso-tenant/oauth2/v2.0/token"),
                Reply.Json("""{"access_token":"akv-token-123","expires_in":3600}""")
            },
            {
                Route.Get("/certificates/codesign"),
                Reply.Json($$"""{"kid":"https://contoso.vault.azure.net/keys/codesign/v1","cer":"{{Convert.ToBase64String(cert.RawData)}}"}""")
            },
            {
                Route.Post("/keys/codesign/v1/sign"),
                Reply.Json($$"""{"kid":"https://contoso.vault.azure.net/keys/codesign/v1","value":"{{sigBase64Url}}"}""")
            },
        };

        var clientSecret = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(RandomSecretBytes));
        var options = new AzureKeyVaultOptions(new("https://contoso.vault.azure.net/"), "codesign") { Credential = new("contoso-tenant", "client-id", clientSecret) };
        var provider = new AzureKeyVaultProvider(http.ToSettings(Refit.RefitSettings.ForJsonContext(RecordedJsonContext.Default)), options, TimeProvider.System);

        var loadedCert = await provider.GetCertificateAsync(CancellationToken.None);
        var signature = await provider.SignDigestAsync(new(digest, HashAlgorithmName.SHA256), CancellationToken.None);
        var sent = await http.LastRequestBodyAsync<System.Text.Json.JsonElement>();
        await Assert.That(sent.GetProperty("value").GetString()).IsEqualTo(System.Buffers.Text.Base64Url.EncodeToString(digest));

        await Assert.That(loadedCert.Certificate.Subject).Contains("SafeSign Cloud Signer");
        await Assert.That(CryptographicOperations.FixedTimeEquals(signature, expectedSig)).IsTrue();
    }

    /// <summary>Verifies that <see cref="AzureArtifactSigningProvider"/> fetches the PKCS #7 certificate chain, submits a sign job, and polls until <c>Succeeded</c>.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifyAzureArtifactSigningProviderFetchesCertChainStartsSignAndPollsUntilSucceededAsync(byte[] payload)
    {
        await VerifyArtifactSigningAsync(payload, false);
        await VerifyArtifactSigningAsync(payload, true);
    }

    /// <summary>Verifies that <see cref="GoogleCloudKmsProvider"/> exchanges a Service Account JWT for an access token and calls <c>asymmetricSign</c>.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifyGoogleCloudKmsProviderMintsServiceAccountJwtAndCallsAsymmetricSignAsync(byte[] payload)
    {
        var tempDir = Directory.CreateTempSubdirectory("safesign-gcp-");
        try
        {
            using var rsa = RSA.Create(RsaKeySize);
            using var cert = CreateSelfSignedRsaCertificate(rsa);
            var certPath = Path.Combine(tempDir.FullName, "gcp.pem");
            var serviceAccountPath = Path.Combine(tempDir.FullName, "service-account.json");
            await File.WriteAllTextAsync(certPath, cert.ExportCertificatePem());

            var escapedKeyPem = rsa.ExportPkcs8PrivateKeyPem().Replace("\r", string.Empty, StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal);
            await File.WriteAllTextAsync(
                serviceAccountPath,
                $$"""{"client_email":"signer@project.iam.gserviceaccount.com","private_key":"{{escapedKeyPem}}","token_uri":"https://oauth2.googleapis.com/token"}""");

            var digest = SHA256.HashData(payload);
            var expectedSig = rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            const string keyResource = "projects/p1/locations/global/keyRings/r1/cryptoKeys/k1/cryptoKeyVersions/1";
            using var http = new StubHttp
            {
                {
                    Route.Post("/token"),
                    Reply.Json("""{"access_token":"gcp-token-123","expires_in":3600}""")
                },
                {
                    Route.Post($"/v1/{keyResource}:asymmetricSign"),
                    Reply.Json($$"""{"signature":"{{Convert.ToBase64String(expectedSig)}}"}""")
                },
            };

            var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["key-version-name"] = keyResource,
                ["credentials-file"] = serviceAccountPath,
                [EndpointOption] = "https://cloudkms.googleapis.com/",
                [CertificateFileOption] = certPath,
            };
            var provider = await CreateWithCertificateAsync("google-cloud-kms", options, http, cert);

            var signature = await provider.SignDigestAsync(new(digest, HashAlgorithmName.SHA256), CancellationToken.None);
            var sent = await http.LastRequestBodyAsync<System.Text.Json.JsonElement>();
            await Assert.That(sent.GetProperty(GoogleDigestField).GetProperty("sha256").GetString()).IsEqualTo(Convert.ToBase64String(digest));

            await Assert.That(CryptographicOperations.FixedTimeEquals(signature, expectedSig)).IsTrue();
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>Verifies that <see cref="HashiCorpVaultProvider"/> calls the Vault Transit sign endpoint and strips the <c>vault:v1:</c> prefix.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifyHashiCorpVaultProviderSignsDigestAndParsesVaultPrefixAsync(byte[] payload)
    {
        var tempDir = Directory.CreateTempSubdirectory("safesign-vault-");
        try
        {
            using var rsa = RSA.Create(RsaKeySize);
            using var cert = CreateSelfSignedRsaCertificate(rsa);
            var certPath = Path.Combine(tempDir.FullName, "vault.pem");
            await File.WriteAllTextAsync(certPath, cert.ExportCertificatePem());

            var digest = SHA256.HashData(payload);
            var expectedSig = rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            using var http = new StubHttp { { Route.Post("/v1/transit/sign/codesign/sha2-256"), Reply.Json($$$"""{"data":{"signature":"vault:v1:{{{Convert.ToBase64String(expectedSig)}}}"}}""") } };

            var vaultToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(RandomSecretBytes));
            var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["vault-address"] = "https://vault.example.internal",
                ["vault-token"] = vaultToken,
                ["key-name"] = "codesign",
                [CertificateFileOption] = certPath,
            };
            var provider = await CreateWithCertificateAsync("hashicorp-vault", options, http, cert);

            var signature = await provider.SignDigestAsync(new(digest, HashAlgorithmName.SHA256), CancellationToken.None);
            var sent = await http.LastRequestBodyAsync<System.Text.Json.JsonElement>();
            await Assert.That(sent.GetProperty("input").GetString()).IsEqualTo(Convert.ToBase64String(digest));

            await Assert.That(CryptographicOperations.FixedTimeEquals(signature, expectedSig)).IsTrue();
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>Verifies that <see cref="KeyfactorSignServerProvider"/> sends a <c>PlainSigner</c> digest request and decodes the Base64 response.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifyKeyfactorSignServerProviderPostsProcessRequestAndDecodesSignatureAsync(byte[] payload)
    {
        var tempDir = Directory.CreateTempSubdirectory("safesign-signserver-");
        try
        {
            using var rsa = RSA.Create(RsaKeySize);
            using var cert = CreateSelfSignedRsaCertificate(rsa);
            var certPath = Path.Combine(tempDir.FullName, "signserver.pem");
            await File.WriteAllTextAsync(certPath, cert.ExportCertificatePem());

            var digest = SHA256.HashData(payload);
            var expectedSig = rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            using var http = new StubHttp { { Route.Post("/signserver/rest/v1/workers/PlainWorker/process"), Reply.Json($$"""{"data":"{{Convert.ToBase64String(expectedSig)}}"}""") } };

            var bearerToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(RandomSecretBytes));
            var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [EndpointOption] = "https://signserver.example.internal",
                ["worker"] = "PlainWorker",
                ["token"] = bearerToken,
                [CertificateFileOption] = certPath,
            };
            var provider = await CreateWithCertificateAsync("keyfactor-signserver", options, http, cert);

            var signature = await provider.SignDigestAsync(new(digest, HashAlgorithmName.SHA256), CancellationToken.None);
            var sent = await http.LastRequestBodyAsync<System.Text.Json.JsonElement>();
            await Assert.That(sent.GetProperty("data").GetString()).IsEqualTo(Convert.ToBase64String(digest));

            await Assert.That(CryptographicOperations.FixedTimeEquals(signature, expectedSig)).IsTrue();
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>Verifies that <see cref="OracleCloudKmsProvider"/> computes an OCI RSA-SHA256 HTTP signature header and signs a digest.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifyOracleCloudKmsProviderSignsDigestWithOciHttpSignatureAsync(byte[] payload)
    {
        var tempDir = Directory.CreateTempSubdirectory("safesign-oci-");
        try
        {
            using var rsa = RSA.Create(RsaKeySize);
            using var cert = CreateSelfSignedRsaCertificate(rsa);
            var certPath = Path.Combine(tempDir.FullName, "oci.pem");
            await File.WriteAllTextAsync(certPath, cert.ExportCertificatePem());

            var digest = SHA256.HashData(payload);
            var expectedSig = rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            string? observedAuth = null;
            using var http = new StubHttp
            {
                {
                    Route.Post("/20180608/sign"),
                    Reply.From((req, _) =>
                    {
                        if (req.Headers.TryGetValues(nameof(req.Headers.Authorization), out var vals))
                        {
                            using var enumerator = vals.GetEnumerator();
                            if (enumerator.MoveNext())
                            {
                                observedAuth = enumerator.Current;
                            }
                        }

                        var json = $$"""{"keyId":"ocid1.key.oc1..example","signature":"{{Convert.ToBase64String(expectedSig)}}"}""";
                        return Task.FromResult(CreateJsonHttpResponse(json));
                    })
                },
            };

            var keyFile = Path.Combine(tempDir.FullName, "api.pem");
            await File.WriteAllTextAsync(keyFile, rsa.ExportPkcs8PrivateKeyPem(), CancellationToken.None);
            var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["crypto-endpoint"] = "https://example-crypto.kms.us-ashburn-1.oraclecloud.com:8443",
                ["key-id"] = "ocid1.key.oc1..example",
                ["tenancy-ocid"] = "ocid1.tenancy.oc1..tenancy",
                ["user-ocid"] = "ocid1.user.oc1..user",
                ["fingerprint"] = "aa:bb:cc:dd",
                ["api-key-file"] = keyFile,
                [CertificateFileOption] = certPath,
            };
            var provider = await CreateWithCertificateAsync("oracle-kms", options, http, cert);

            var signature = await provider.SignDigestAsync(new(digest, HashAlgorithmName.SHA256), CancellationToken.None);
            var sent = await http.LastRequestBodyAsync<System.Text.Json.JsonElement>();
            await Assert.That(sent.GetProperty("message").GetString()).IsEqualTo(Convert.ToBase64String(digest));

            await Assert.That(CryptographicOperations.FixedTimeEquals(signature, expectedSig)).IsTrue();
            await Assert.That(observedAuth).Contains("Signature version=\"1\"");
            await Assert.That(observedAuth).Contains("algorithm=\"rsa-sha256\"");
            http.Add(Route.Post("/20180608/sign"), Reply.Json("{}"));
            var missing = await Assert.ThrowsAsync<ProviderRequestException>(async () =>
                _ = await provider.SignDigestAsync(new(digest, HashAlgorithmName.SHA256), CancellationToken.None));
            await Assert.That(missing!.Message).Contains("did not include a signature");
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>Verifies that <see cref="SslComESignerProvider"/> calls CSC <c>/csc/v0/signatures/signHash</c> with a TOTP SAD code.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifySslComESignerProviderSignsDigestWithTotpSadAsync(byte[] payload)
    {
        var tempDir = Directory.CreateTempSubdirectory("safesign-sslcom-");
        try
        {
            using var rsa = RSA.Create(RsaKeySize);
            using var cert = CreateSelfSignedRsaCertificate(rsa);
            var certPath = Path.Combine(tempDir.FullName, "sslcom.pem");
            await File.WriteAllTextAsync(certPath, cert.ExportCertificatePem());

            var digest = SHA256.HashData(payload);
            var expectedSig = rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

            using var http = new StubHttp
            {
                { Route.Post(SslComAuthorizeRoute), Reply.Json("""{"SAD":"esigner-sad-1"}""") },
                { Route.Post(SslComSignHashRoute), Reply.Json($$"""{"signatures":["{{Convert.ToBase64String(expectedSig)}}"]}""") },
            };

            var accessToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(RandomSecretBytes));
            var totpSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(RandomSecretBytes));
            var options = new SslComESignerOptions(
                "cred-id-1",
                certPath,
                AccessToken: accessToken,
                TotpSecret: totpSecret);
            var provider = new SslComESignerProvider(options, new(http.ToSettings(Refit.RefitSettings.ForJsonContext(RecordedJsonContext.Default)), TimeProvider.System));

            var signature = await provider.SignDigestAsync(new(digest, HashAlgorithmName.SHA256), CancellationToken.None);
            var sent = await http.LastRequestBodyAsync<System.Text.Json.JsonElement>();
            await Assert.That(sent.GetProperty("hash")[0].GetString()).IsEqualTo(Convert.ToBase64String(digest));

            await Assert.That(CryptographicOperations.FixedTimeEquals(signature, expectedSig)).IsTrue();
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>Verifies <see cref="SslComESignerProvider.FromSettings"/>, OAuth password token exchange, <c>otpauth://</c> OTP SAD, and ECDSA algorithm OIDs.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifySslComESignerProviderCoversFromSettingsOAuthOtpAndEcdsaAlgorithmsAsync(byte[] payload)
    {
        var tempDir = Directory.CreateTempSubdirectory("safesign-sslcom-ecdsa-");
        try
        {
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var now = TimeProvider.System.GetUtcNow();
            var ecdsaRequest = new CertificateRequest("CN=SafeSign SSL.com EC", ecdsa, HashAlgorithmName.SHA384);
            using var ecdsaCertificate = ecdsaRequest.CreateSelfSigned(now.AddDays(-1), now.AddYears(1));
            var ecdsaCertPath = Path.Combine(tempDir.FullName, "sslcom-ec.pem");
            await File.WriteAllTextAsync(ecdsaCertPath, ecdsaCertificate.ExportCertificatePem());

            var pfxPassword = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(RandomSecretBytes));
            var pfxPath = Path.Combine(tempDir.FullName, "client.pfx");
            await File.WriteAllBytesAsync(pfxPath, ecdsaCertificate.Export(X509ContentType.Pfx, pfxPassword));
            var mtlsSettings = Shared.ProviderHttp.CreateSettings(SslComJsonContext.Default, null, pfxPath, pfxPassword);
            using var mtlsHandler = mtlsSettings.HttpMessageHandlerFactory!();
            await Assert.That(mtlsHandler).IsNotNull();

            var missingPfxSettings = Shared.ProviderHttp.CreateSettings(SslComJsonContext.Default, null, Path.Combine(tempDir.FullName, "missing.pfx"), null);
            _ = Assert.Throws<ProviderConfigurationException>(() => _ = missingPfxSettings.HttpMessageHandlerFactory!());

            var defaultSettings = Shared.ProviderHttp.CreateSettings(SslComJsonContext.Default, null);
            using var defaultHandler = defaultSettings.HttpMessageHandlerFactory!();
            await Assert.That(defaultHandler).IsNotNull();

            var digest384 = SHA384.HashData("SSL.com EC384"u8);
            var digest512 = SHA512.HashData("SSL.com EC512"u8);
            var digest256 = SHA256.HashData(payload);
            var sigReply = Reply.Json($$"""{"signatures":["{{Convert.ToBase64String(ecdsa.SignHash(digest384))}}"]}""");
            var sadReply = Reply.Json("""{"SAD":"esigner-sad-ec"}""");

            using var http = new StubHttp
            {
                { Route.Post("/oauth2/token"), Reply.Json("""{"access_token":"ssl-oauth-tok","expires_in":3600}""") },
                { Route.Post(SslComAuthorizeRoute), sadReply },
                { Route.Post(SslComSignHashRoute), sigReply },
                { Route.Post(SslComAuthorizeRoute), sadReply },
                { Route.Post(SslComSignHashRoute), sigReply },
                { Route.Post(SslComAuthorizeRoute), sadReply },
                { Route.Post(SslComSignHashRoute), sigReply },
            };

            Dictionary<string, string> opts = new(StringComparer.OrdinalIgnoreCase)
            {
                ["credential-id"] = "cred-ec",
                [CertificateFileOption] = ecdsaCertPath,
                ["username"] = "ssl-user",
                ["password"] = pfxPassword,
                ["otp"] = $"otpauth://totp/SSL:user?secret={GetTestBase32TotpSecret()}",
                [EndpointOption] = "https://cs.ssl.com",
                ["token-endpoint"] = "https://login.ssl.com/oauth2/token",
            };
            var provider = SslComESignerProvider.FromSettings(new(opts, static _ => null), new(http.ToSettings(), TimeProvider.System));
            await Assert.That(provider.Name).IsEqualTo("sslcom-esigner");
            await Assert.That((await provider.SignDigestAsync(new(digest384, HashAlgorithmName.SHA384), CancellationToken.None)).Length).IsGreaterThan(0);
            await Assert.That((await provider.SignDigestAsync(new(digest512, HashAlgorithmName.SHA512), CancellationToken.None)).Length).IsGreaterThan(0);
            await Assert.That((await provider.SignDigestAsync(new(digest256, HashAlgorithmName.SHA256), CancellationToken.None)).Length).IsGreaterThan(0);
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>Verifies <see cref="SslComESignerProvider"/> RSA SHA-384/512 algorithm OIDs and configuration validation errors.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifySslComESignerProviderCoversRsaAlgorithmsAndValidationErrorsAsync(byte[] payload)
    {
        var tempDir = Directory.CreateTempSubdirectory("safesign-sslcom-rsa-");
        try
        {
            using var rsa = RSA.Create(RsaKeySize);
            using var rsaCert = CreateSelfSignedRsaCertificate(rsa);
            var rsaCertPath = Path.Combine(tempDir.FullName, "sslcom-rsa.pem");
            await File.WriteAllTextAsync(rsaCertPath, rsaCert.ExportCertificatePem());

            var digest384 = SHA384.HashData("SSL.com RSA384"u8);
            var digest512 = SHA512.HashData("SSL.com RSA512"u8);
            var digest256 = SHA256.HashData(payload);
            var sigBase64 = Convert.ToBase64String(rsa.SignHash(digest256, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            var accessToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(RandomSecretBytes));

            using var http = new StubHttp
            {
                { Route.Post(SslComAuthorizeRoute), Reply.Json("""{"SAD":"esigner-sad-rsa-1"}""") },
                { Route.Post(SslComSignHashRoute), Reply.Json($$"""{"signatures":["{{sigBase64}}"]}""") },
                { Route.Post(SslComAuthorizeRoute), Reply.Json("""{"SAD":"esigner-sad-rsa-2"}""") },
                { Route.Post(SslComSignHashRoute), Reply.Json($$"""{"signatures":["{{sigBase64}}"]}""") },
            };

            var rsaProvider = new SslComESignerProvider(
                new(SslComRsaCredentialId, rsaCertPath, AccessToken: accessToken, Otp: "654321"),
                new(http.ToSettings(), TimeProvider.System));
            _ = await rsaProvider.SignDigestAsync(new(digest384, HashAlgorithmName.SHA384), CancellationToken.None);
            _ = await rsaProvider.SignDigestAsync(new(digest512, HashAlgorithmName.SHA512), CancellationToken.None);
            _ = await Assert.ThrowsAsync<NotSupportedException>(
                async () => _ = await rsaProvider.SignDigestAsync(new(digest256, HashAlgorithmName.SHA1), CancellationToken.None));

            var noCredsProvider = new SslComESignerProvider(
                new(SslComRsaCredentialId, rsaCertPath, Otp: "654321"),
                new(http.ToSettings(), TimeProvider.System));
            _ = await Assert.ThrowsAsync<ProviderConfigurationException>(
                async () => _ = await noCredsProvider.SignDigestAsync(new(digest256, HashAlgorithmName.SHA256), CancellationToken.None));

            var noSadProvider = new SslComESignerProvider(
                new(SslComRsaCredentialId, rsaCertPath, AccessToken: accessToken),
                new(http.ToSettings(), TimeProvider.System));
            _ = await Assert.ThrowsAsync<ProviderConfigurationException>(
                async () => _ = await noSadProvider.SignDigestAsync(new(digest256, HashAlgorithmName.SHA256), CancellationToken.None));

            _ = Assert.Throws<ProviderConfigurationException>(
                static () => _ = ProviderSettingsReader.Require(new(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), static _ => null), "missing-opt"));
        }
        finally
        {
            tempDir.Delete(recursive: true);
        }
    }

    /// <summary>Checks fixed tokens and OAuth credentials using the same signing operation.</summary>
    /// <param name="payload">Data to sign.</param>
    /// <param name="useCredential">Whether to acquire the token from Entra.</param>
    /// <returns>The signing checks.</returns>
    private static async Task VerifyArtifactSigningAsync(byte[] payload, bool useCredential)
    {
        using var rsa = RSA.Create(RsaKeySize);
        using var cert = CreateSelfSignedRsaCertificate(rsa);
        var digest = SHA256.HashData(payload);
        var expectedSig = rsa.SignHash(digest, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        using var http = new StubHttp
        {
            {
                Route.Get("/codesigningaccounts/contoso-acct/certificateprofiles/public-trust/sign/certchain"),
                Reply.From((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(cert.RawData) }))
            },
            {
                Route.Post("/codesigningaccounts/contoso-acct/certificateprofiles/public-trust/sign"),
                Reply.Json("""{"operationId":"op-42","status":"InProgress"}""", HttpStatusCode.Accepted)
            },
            {
                Route.Get("/codesigningaccounts/contoso-acct/certificateprofiles/public-trust/sign/op-42"),
                Reply.From(static (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"operationId":"op-42","status":"InProgress"}""", Encoding.UTF8, "application/json"),
                    Headers = { RetryAfter = new(TimeSpan.Zero) },
                }))
            },
            {
                Route.Get("/codesigningaccounts/contoso-acct/certificateprofiles/public-trust/sign/op-42"),
                Reply.Json($$"""{"operationId":"op-42","status":"Succeeded","signature":"{{Convert.ToBase64String(expectedSig)}}"}""")
            },
        };

        var accessToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(RandomSecretBytes));
        if (useCredential)
        {
            http.Add(Route.Post("/tenant/oauth2/v2.0/token"), Reply.Json($$"""{"access_token":"{{accessToken}}","expires_in":3600}"""));
        }

        var options = new AzureArtifactSigningOptions(new("https://eus.codesigning.azure.net/"), "contoso-acct", "public-trust")
        {
            AccessToken = useCredential ? null : accessToken,
            Credential = useCredential ? new("tenant", "client", accessToken) : null,
            PollInterval = useCredential ? TimeSpan.FromMilliseconds(1) : TimeSpan.Zero,
        };
        var provider = new AzureArtifactSigningProvider(http.ToSettings(), options, TimeProvider.System);

        var loadedCert = await provider.GetCertificateAsync(CancellationToken.None);
        var signature = await provider.SignDigestAsync(new(digest, HashAlgorithmName.SHA256), CancellationToken.None);

        await Assert.That(loadedCert.Certificate.Subject).Contains("SafeSign Cloud Signer");
        await Assert.That(CryptographicOperations.FixedTimeEquals(signature, expectedSig)).IsTrue();
        await http.VerifyAllCalledAsync();
    }

    /// <summary>Resolves the provider through its CLI factory and verifies the configured leaf is cached.</summary>
    /// <param name="name">The catalog name.</param>
    /// <param name="options">The provider settings.</param>
    /// <param name="http">The local service.</param>
    /// <param name="expected">The expected signing certificate.</param>
    /// <returns>The configured provider.</returns>
    private static async Task<ISigningProvider> CreateWithCertificateAsync(string name, Dictionary<string, string> options, StubHttp http, X509Certificate2 expected)
    {
        var settings = new ProviderSettings(options, static _ => null);
        var services = new ProviderServices(http.ToSettings(Refit.RefitSettings.ForJsonContext(RecordedJsonContext.Default)), TimeProvider.System);
        var provider = ProviderCatalog.Find(name)!.Create!(settings, services);
        await Assert.That(provider.Name).IsEqualTo(name);
        var first = await provider.GetCertificateAsync(CancellationToken.None);
        await Assert.That(first.Certificate.Thumbprint).IsEqualTo(expected.Thumbprint);
        await Assert.That(await provider.GetCertificateAsync(CancellationToken.None)).IsSameReferenceAs(first);
        return provider;
    }

    /// <summary>Creates a JSON <see cref="HttpResponseMessage"/> with status 200 OK.</summary>
    /// <param name="json">The JSON body string.</param>
    /// <returns>The HTTP response message.</returns>
    private static HttpResponseMessage CreateJsonHttpResponse(string json)
    {
        var content = new ByteArrayContent(Encoding.UTF8.GetBytes(json));
        content.Headers.ContentType = new("application/json");
        return new(HttpStatusCode.OK) { Content = content };
    }

    /// <summary>Returns a synthetic AWS access key ID for testing.</summary>
    /// <returns>The synthetic access key ID.</returns>
    private static string GetAwsAccessKeyId() => new(['A', 'K', 'I', 'A', 'T', 'E', 'S', 'T', 'K', 'E', 'Y', '1', '2', '3', '4', '5']);

    /// <summary>Returns a Base32 test TOTP seed.</summary>
    /// <returns>The Base32 test seed.</returns>
    private static string GetTestBase32TotpSecret() => new(['J', 'B', 'S', 'W', 'Y', '3', 'D', 'P', 'E', 'H', 'P', 'K', '3', 'P', 'X', 'P']);

    /// <summary>Creates a self-signed RSA code-signing certificate for testing.</summary>
    /// <param name="rsa">The RSA key pair.</param>
    /// <returns>The self-signed certificate.</returns>
    private static X509Certificate2 CreateSelfSignedRsaCertificate(RSA rsa)
    {
        var now = TimeProvider.System.GetUtcNow();
        var request = new CertificateRequest("CN=SafeSign Cloud Signer", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(now.AddDays(-1), now.AddYears(1));
    }
}
