// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;

namespace SafeSign.Providers.Tests.Fuzzing;

/// <summary>Checks EnterpriseProvider behavior with generated signing inputs.</summary>
public sealed class EnterpriseProviderFuzzTests
{
    /// <summary>Maximum payload length for generated signing cases.</summary>
    private const int MaxPayloadBytes = 4097;

    /// <summary>Number of generated cases per operation that creates real keys and files.</summary>
    private const int SigningCases = 8;

    /// <summary>Checks incomplete credential responses and polling failures over generated signing requests.</summary>
    /// <returns>The provider checks.</returns>
    [Test]
    public Task SessionAndPollingErrorsNeverPublishASignature() =>
        Gen.Byte.Array[1, 24].SampleAsync(static bytes => EnterpriseSessionTests.VerifyAsync(Convert.ToHexString(bytes), bytes), iter: SigningCases);

    /// <summary>Checks every credential form for generated payloads signed through CSC.</summary>
    /// <returns>The CSC checks.</returns>
    [Test]
    public Task LocalCertificateAndOtpSelectTheExpectedKey() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(EnterpriseProviderTests.VerifyCscOtpAsync, iter: SigningCases, threads: 1);

    /// <summary>Verifies provider-specific algorithm names, DER and JSON digests for generated messages.</summary>
    /// <param name="bits">The algorithm size.</param>
    /// <param name="digestOid">The digest object identifier.</param>
    /// <param name="ecdsaOid">The ECDSA signature object identifier.</param>
    /// <param name="rsaOid">The RSA signature object identifier.</param>
    /// <returns>The identifier checks.</returns>
    [Test]
    [Arguments("256", "2.16.840.1.101.3.4.2.1", "1.2.840.10045.4.3.2", "1.2.840.113549.1.1.11")]
    [Arguments("384", "2.16.840.1.101.3.4.2.2", "1.2.840.10045.4.3.3", "1.2.840.113549.1.1.12")]
    [Arguments("512", "2.16.840.1.101.3.4.2.3", "1.2.840.10045.4.3.4", "1.2.840.113549.1.1.13")]
    public Task WireIdentifiersSelectTheCorrectDigest(string bits, string digestOid, string ecdsaOid, string rsaOid) =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(bytes => ProviderAlgorithmTests.VerifyIdentifiersAsync(bits, digestOid, ecdsaOid, rsaOid, bytes), iter: 32);

    /// <summary>Checks that unrecognized algorithm names never map to a supported service name.</summary>
    [Test]
    public void UnknownAlgorithmsAreRejected() =>
        Gen.Byte.Array[1, 32].Sample(static bytes => ProviderAlgorithmTests.VerifyUnsupported(Convert.ToHexString(bytes)), iter: 32);

    /// <summary>Checks returned signatures against the configured public key and generated message.</summary>
    /// <param name="service">The service contract.</param>
    /// <param name="der">Whether the service returns a DER-encoded signature.</param>
    /// <returns>The service checks.</returns>
    [Test]
    [Arguments("signpath", true)]
    [Arguments("signpath", false)]
    [Arguments("digicert", true)]
    [Arguments("fortanix", true)]
    [Arguments("venafi", false)]
    [Arguments("garasign", true)]
    [Arguments("codesignsecure", true)]
    [Arguments("signserver", true)]
    [Arguments("vault", true)]
    public Task EcdsaReplyMatchesTheDigest(string service, bool der) =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(bytes => RemoteEcdsaSigningTests.VerifyGeneratedAsync(service, der, bytes), iter: SigningCases, threads: 1);

    /// <summary>Verifies that <c>DigiCertKeyLockerProvider</c> resolves a certificate by alias and signs a SHA-256 digest.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task DigiCertKeyLockerProvider_FetchesCertificateAndSignsDigest() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            EnterpriseProviderTests.VerifyDigiCertKeyLockerProviderFetchesCertificateAndSignsDigestAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>CodeSignSecureProvider</c> exchanges credentials for a token, loads the PEM certificate, and decodes the hex signature.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task CodeSignSecureProvider_LogsInFetchesPemCertificateAndSignsDigest() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            EnterpriseProviderTests.VerifyCodeSignSecureProviderLogsInFetchesPemCertificateAndSignsDigestAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>FortanixDsmProvider</c> authenticates a session and signs a SHA-256 digest.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task FortanixDsmProvider_AuthenticatesSessionAndSignsDigest() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            EnterpriseProviderTests.VerifyFortanixDsmProviderAuthenticatesSessionAndSignsDigestAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>GaraSignProvider</c> authenticates, decodes signed-byte certificate chains, and polls <c>IN_PROGRESS</c> sign operations.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task GaraSignProvider_AuthenticatesLoadsKeystoreAndPollsSignOperation() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            EnterpriseProviderTests.VerifyGaraSignProviderAuthenticatesLoadsKeystoreAndPollsSignOperationAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>SignPathProvider</c> retrieves policy certificates and submits fast hash signing requests.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task SignPathProvider_FetchesSigningPolicyAndSubmitsFastSigningRequest() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            EnterpriseProviderTests.VerifySignPathProviderFetchesSigningPolicyAndSubmitsFastSigningRequestAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>CscProvider</c> fetches credentials info, authorizes a SAD token, and signs a digest via <c>signatures/signHash</c>.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task CscProvider_AuthorizesCredentialAndSignsHash() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            EnterpriseProviderTests.VerifyCscProviderAuthorizesCredentialAndSignsHashAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>Verifies that <c>VenafiProvider</c> authenticates via OAuth, queries <c>getobjects</c>, and signs an RSA DigestInfo via <c>vedhsm/api/sign</c>.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task VenafiProvider_AuthenticatesLoadsCertificateAndSignsDigest() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            EnterpriseProviderTests.VerifyVenafiProviderAuthenticatesLoadsCertificateAndSignsDigestAsync,
            iter: SigningCases,
            threads: 1);
}
