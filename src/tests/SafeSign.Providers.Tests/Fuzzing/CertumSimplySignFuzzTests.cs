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

    /// <summary>Checks that end-user diagnostics never echo unrecognized login text.</summary>
    /// <returns>The simulated login checks.</returns>
    [Test]
    public Task ForbiddenCasLoginHidesPrivateText() =>
        Gen.Byte.Array[1, MaxPayloadBytes].SampleAsync(
            static bytes => CertumSimplySignTests.VerifyForbiddenCasResponseAsync($"user-{Convert.ToHexString(bytes)}"),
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
