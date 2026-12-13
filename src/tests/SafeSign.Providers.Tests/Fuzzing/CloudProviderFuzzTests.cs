// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;

namespace SafeSign.Providers.Tests.Fuzzing;

/// <summary>Checks CloudProvider behavior with generated signing inputs.</summary>
public sealed class CloudProviderFuzzTests
{
    /// <summary>Maximum payload length for generated signing cases.</summary>
    private const int MaxPayloadBytes = 4097;

    /// <summary>Number of generated cases per operation that creates real keys and files.</summary>
    private const int SigningCases = 8;

    /// <summary>Checks cloud signature normalization against an independent P-256 signature verifier.</summary>
    /// <returns>The service checks.</returns>
    [Test]
    public Task CloudSignaturesVerifyForEveryMessage() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(CloudSignatureEncodingTests.VerifyAsync, iter: SigningCases);

    /// <summary>Checks service account assertions over generated identifiers and issuance times.</summary>
    /// <returns>The JWT checks.</returns>
    [Test]
    public Task ServiceAccountClaimsMatchTheSignedInput() =>
        Gen.Select(Gen.Byte.Array[1, 16], Gen.Int[0, int.MaxValue]).SampleAsync(
            static (bytes, seconds) => GoogleServiceAccountTokenTests.VerifyAsync(Convert.ToHexString(bytes), DateTimeOffset.FromUnixTimeSeconds(seconds)),
            iter: SigningCases);

    /// <summary>Verifies that <c>AwsKmsProvider</c> signs a digest with AWS SigV4 headers and <c>TrentService.Sign</c>.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task AwsKmsProvider_SignsDigestWithSigV4AuthorizationHeader() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CloudProviderTests.VerifyAwsKmsProviderSignsDigestWithSigV4AuthorizationHeaderAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>AzureKeyVaultProvider</c> fetches the Entra ID token, certificate bundle, and Base64Url signature.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task AzureKeyVaultProvider_AcquiresEntraTokenLoadsCertificateAndSignsDigest() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CloudProviderTests.VerifyAzureKeyVaultProviderAcquiresEntraTokenLoadsCertificateAndSignsDigestAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>AzureArtifactSigningProvider</c> fetches the PKCS #7 certificate chain, submits a sign job, and polls until <c>Succeeded</c>.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task AzureArtifactSigningProvider_FetchesCertChainStartsSignAndPollsUntilSucceeded() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CloudProviderTests.VerifyAzureArtifactSigningProviderFetchesCertChainStartsSignAndPollsUntilSucceededAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>GoogleCloudKmsProvider</c> exchanges a Service Account JWT for an access token and calls <c>asymmetricSign</c>.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task GoogleCloudKmsProvider_MintsServiceAccountJwtAndCallsAsymmetricSign() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CloudProviderTests.VerifyGoogleCloudKmsProviderMintsServiceAccountJwtAndCallsAsymmetricSignAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>HashiCorpVaultProvider</c> calls the Vault Transit sign endpoint and strips the <c>vault:v1:</c> prefix.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task HashiCorpVaultProvider_SignsDigestAndParsesVaultPrefix() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CloudProviderTests.VerifyHashiCorpVaultProviderSignsDigestAndParsesVaultPrefixAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>KeyfactorSignServerProvider</c> sends a <c>PlainSigner</c> digest request and decodes the Base64 response.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task KeyfactorSignServerProvider_PostsProcessRequestAndDecodesSignature() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CloudProviderTests.VerifyKeyfactorSignServerProviderPostsProcessRequestAndDecodesSignatureAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>OracleCloudKmsProvider</c> computes an OCI RSA-SHA256 HTTP signature header and signs a digest.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task OracleCloudKmsProvider_SignsDigestWithOciHttpSignature() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CloudProviderTests.VerifyOracleCloudKmsProviderSignsDigestWithOciHttpSignatureAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>SslComESignerProvider</c> calls CSC <c>/csc/v0/signatures/signHash</c> with a TOTP SAD code.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task SslComESignerProvider_SignsDigestWithTotpSad() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CloudProviderTests.VerifySslComESignerProviderSignsDigestWithTotpSadAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies <c>SslComESignerProvider.FromSettings</c>, OAuth password token exchange, <c>otpauth://</c> OTP SAD, and ECDSA algorithm OIDs.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task SslComESignerProvider_CoversFromSettingsOAuthOtpAndEcdsaAlgorithms() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CloudProviderTests.VerifySslComESignerProviderCoversFromSettingsOAuthOtpAndEcdsaAlgorithmsAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies <c>SslComESignerProvider</c> RSA SHA-384/512 algorithm OIDs and configuration validation errors.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task SslComESignerProvider_CoversRsaAlgorithmsAndValidationErrors() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CloudProviderTests.VerifySslComESignerProviderCoversRsaAlgorithmsAndValidationErrorsAsync,
            iter: SigningCases,
            threads: 1);
}
