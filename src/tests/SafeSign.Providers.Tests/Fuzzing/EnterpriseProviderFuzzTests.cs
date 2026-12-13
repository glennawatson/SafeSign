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
