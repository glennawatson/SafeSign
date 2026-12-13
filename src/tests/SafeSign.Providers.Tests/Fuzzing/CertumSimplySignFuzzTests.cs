// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;
using SafeSign.Providers.Certum;

namespace SafeSign.Providers.Tests.Fuzzing;

/// <summary>Checks CertumSimplySign behavior with generated signing inputs.</summary>
public sealed class CertumSimplySignFuzzTests
{
    /// <summary>Maximum payload length for generated signing cases.</summary>
    private const int MaxPayloadBytes = 4097;

    /// <summary>Number of generated cases per operation that creates real keys and files.</summary>
    private const int SigningCases = 8;

    /// <summary>Checks issuer selection and unreachable issuer URLs for independently generated subjects.</summary>
    /// <returns>The certificate chain checks.</returns>
    [Test]
    public Task DownloadedChainMustMatchTheIssuer() =>
        Gen.Byte.Array[1, 12].SampleAsync(
            static async bytes =>
            {
                var id = Convert.ToHexString(bytes);
                await CertumSimplySignTests.VerifyDownloadedIssuerAsync(id);
                await CertumSimplySignTests.VerifyMissingIssuerAsync(id);
            },
            iter: 4,
            threads: 1);

    /// <summary>Checks extraction with independent generated boundaries and encoded certificate data.</summary>
    /// <returns>The multipart checks.</returns>
    [Test]
    public Task MultipartReturnsOnlyCertificateData() =>
        Gen.Select(Gen.Byte.Array[1, 16], Gen.Byte.Array[1, 64]).SampleAsync(
            static (boundary, payload) => CertumSimplySignTests.VerifyMultipartAsync($"b-{Convert.ToHexString(boundary)}", $"cert-{Convert.ToBase64String(payload)}"),
            iter: 32);

    /// <summary>Checks failed refresh fallback for generated identities, and that credentials are never echoed.</summary>
    /// <returns>The authentication checks.</returns>
    [Test]
    public Task RefreshFallbackRequiresBothCredentials() =>
        Gen.Byte.Array[1, 16].SampleAsync(static marker => CertumRefreshTests.VerifyRefreshAsync(Convert.ToHexString(marker)), iter: SigningCases);

    /// <summary>Checks that a failed card lookup cannot fall back to another identity.</summary>
    /// <returns>The generated configuration checks.</returns>
    [Test]
    public Task RejectsUnavailableCardIdentities() =>
        Gen.Byte.Array[1, 16].SampleAsync(static bytes => CertumSimplySignTests.VerifyRejectedCardSelectionAsync(Convert.ToHexString(bytes)), iter: SigningCases);

    /// <summary>Checks that a relative server-supplied task link selects the right certificate.</summary>
    /// <returns>The generated polling checks.</returns>
    [Test]
    public Task FollowsTheReturnedTaskIdentifier() =>
        Gen.Byte.Array[1, 16].SampleAsync(static bytes => CertumSimplySignTests.VerifyCardPollingAsync(Convert.ToHexString(bytes)), iter: SigningCases);

    /// <summary>Checks that the CAS redirects and token handoff work across different authorization codes.</summary>
    /// <returns>The generated redirect checks.</returns>
    [Test]
    public Task AuthorizationCodeSurvivesRedirects() =>
        Gen.Select(Gen.Byte.Array[1, 16], Gen.Int[0, 999_999]).SampleAsync(
            static (code, otp) => CertumSimplySignTests.VerifyCasRedirectsAsync(Convert.ToHexString(code), otp.ToString("D6", System.Globalization.CultureInfo.InvariantCulture)),
            iter: SigningCases);

    /// <summary>Checks selection by serial and by certificate fingerprint on generated identities.</summary>
    /// <returns>The selection checks.</returns>
    [Test]
    public Task SelectsOnlyTheRequestedCard() =>
        Gen.Select(Gen.Byte.Array[1, 16], Gen.Byte.Array[1, 16]).SampleAsync(
            static async (first, second) =>
            {
                var subject = Convert.ToHexString(first);
                await CertumCardSelectionTests.VerifyCardsAsync($"A{subject}", $"B{Convert.ToHexString(second)}");
                await CertumCardSelectionTests.VerifyFingerprintsAsync(subject);
            },
            iter: SigningCases);

    /// <summary>Checks the post-login redirect cap on generated service paths.</summary>
    /// <returns>The redirect and lifetime checks.</returns>
    [Test]
    public Task RedirectCyclesAreBounded() =>
        Gen.Byte.Array[1, 16].SampleAsync(static path => CertumResponseOwnershipTests.VerifyRedirectLimitAsync($"/{Convert.ToHexString(path)}"), iter: SigningCases);

    /// <summary>Checks that end-user diagnostics never echo unrecognized login text.</summary>
    /// <returns>The simulated login checks.</returns>
    [Test]
    public Task ForbiddenCasLoginHidesPrivateText() =>
        Gen.Byte.Array[1, MaxPayloadBytes].SampleAsync(
            static async bytes =>
            {
                var account = $"user-{Convert.ToHexString(bytes)}@example.invalid";
                await CertumSimplySignTests.VerifyForbiddenCasResponseAsync(account);
                await CertumSimplySignTests.VerifyRejectedLoginAsync(account);
            },
            iter: SigningCases,
            threads: 1);

    /// <summary>Checks that the visible CAS error is selected over a decorative icon and HTML entities are decoded.</summary>
    [Test]
    public void VisibleErrorWinsOverSvg() =>
        Gen.Byte.Array[1, 32].Sample(static bytes =>
        {
            var marker = Convert.ToHexString(bytes);
            var html = $"<div class='ds-form-message--error'><span><svg><use href='icon'/></svg></span><span>{marker} &amp; retry</span></div>";
            return CertumRequests.ExtractCasErrorMessage(html) == $"{marker} & retry";
        });

    /// <summary>
    /// Verifies the full Certum SimplySign CAS OAuth 2.0 login, SCS1_ATOM card &amp; certificate materialization,
    /// digest signing with transient 503 retry, and automatic <c>refresh_token</c> renewal when the initial token expires.
    /// </summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task CertumSimplySignProvider_LogsInMaterializesCardSignsDigestAndRefreshesExpiredToken() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CertumSimplySignTests.VerifyCertumSimplySignProviderLogsInMaterializesCardSignsDigestAndRefreshesExpiredTokenAsync,
            iter: SigningCases,
            threads: 1);

    /// <summary>
    /// Verifies <c>CertumOptions</c> validation, <c>CertumRequests.DigestType</c>,
    /// <c>CertumRequests.ExtractHiddenInputValue</c>, and <c>CertumRequests.ExtractCasErrorMessage</c>.
    /// </summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task CertumRequests_HelpersAndOptionsCoverAllBranches() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            CertumSimplySignTests.VerifyCertumRequestsHelpersAndOptionsCoverAllBranchesAsync,
            iter: SigningCases,
            threads: 1);
}
