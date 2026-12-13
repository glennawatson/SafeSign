// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Net;
using System.Security.Cryptography;
using Refit;
using Refit.Testing;
using SafeSign.Providers.AzureArtifactSigning;
using SafeSign.Providers.GaraSign;
using SafeSign.Providers.Shared;
using SafeSign.Providers.SignServer;
using SafeSign.Providers.SslCom;

namespace SafeSign.Providers.Tests;

/// <summary>Verifies actionable failure messages and bounded provider responses.</summary>
public sealed class ProviderFailureTests
{
    /// <summary>The TokenPath fixture value.</summary>
    private const string TokenPath = "/token";

    /// <summary>The PrivateBody fixture value.</summary>
    private const string PrivateBody = "private body";

    /// <summary>The TestOrigin fixture value.</summary>
    private const string TestOrigin = "https://test.invalid";

    /// <summary>The length of a mock bearer token.</summary>
    private const int TokenLength = 32;

    /// <summary>The operation label shown to users.</summary>
    private const string Operation = "Certificate lookup";

    /// <summary>Checks error and deserialization failures produced by the real Refit transport.</summary>
    /// <param name="status">The OAuth endpoint status.</param>
    /// <param name="hint">The expected guidance.</param>
    /// <returns>The response checks.</returns>
    [Test]
    [Arguments(HttpStatusCode.OK, "could not be read")]
    [Arguments(HttpStatusCode.Forbidden, "permission")]
    public async Task RefitResponseFailureHidesRemoteContent(HttpStatusCode status, string hint)
    {
        using var http = new StubHttp { { Route.Post(TokenPath), Reply.From((_, _) => Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(PrivateBody) })) } };
        var failure = await Assert.ThrowsAsync<ProviderRequestException>(
            async () => _ = await OAuthTokenClient.RequestAsync(http.ToSettings(), new("https://test.invalid/token"), [], TimeProvider.System, CancellationToken.None));
        await Assert.That(failure!.Message).Contains(hint);
        await Assert.That(failure.Message).DoesNotContain(PrivateBody);
    }

    /// <summary>Checks that an empty Azure certificate chain cannot start a signing session.</summary>
    /// <returns>The certificate checks.</returns>
    [Test]
    public Task AzureRequiresCertificateChain() => VerifyEmptyChainAsync("account", RandomNumberGenerator.GetHexString(TokenLength));

    /// <summary>Checks that a rejected keystore cannot disclose a remote error message.</summary>
    /// <returns>The keystore checks.</returns>
    [Test]
    public async Task GaraSignReportsKeystorePermissions()
    {
        using var http = new StubHttp { { Route.Post("/keystore"), Reply.Json($$"""{"status":"FAILURE","message":"{{PrivateBody}}"}""") } };
        var provider = new GaraSignProvider(http.ToSettings(), new("test") { Endpoint = new(TestOrigin), SessionToken = RandomNumberGenerator.GetHexString(TokenLength) }, TimeProvider.System);
        var failure = await Assert.ThrowsAsync<ProviderRequestException>(async () => _ = await provider.GetCertificateAsync(CancellationToken.None));
        await Assert.That(failure!.Message).Contains("key permissions");
        await Assert.That(failure.Message).DoesNotContain(PrivateBody);
    }

    /// <summary>Checks that an invalid SSL.com OTP key never reaches the signing service or the diagnostic.</summary>
    /// <returns>The configuration checks.</returns>
    [Test]
    public async Task InvalidOtpKeyIsNotDisclosed()
    {
        using var http = new StubHttp();
        var api = SslComRequests.CreateApi(http.ToSettings(), new(TestOrigin));
        var options = new SslComESignerOptions("credential", "unused") { TotpSecret = $"{TestOtp.CreateKey()}!" };
        var failure = await Assert.ThrowsAsync<ProviderConfigurationException>(
            () => SslComRequests.SignAsync(
                api,
                options,
                RandomNumberGenerator.GetHexString(TokenLength),
                PublicKeyKind.Rsa,
                new(default, HashAlgorithmName.SHA256),
                new(TimeProvider.System, ProviderRetryOptions.FastTest),
                CancellationToken.None));
        await Assert.That(failure!.Message).Contains("neither valid Base32 nor Base64");
        await Assert.That(failure.Message).DoesNotContain(options.TotpSecret);
    }

    /// <summary>Checks status-specific guidance without echoing a remote error body.</summary>
    /// <param name="status">The provider response status.</param>
    /// <param name="hint">The expected guidance.</param>
    /// <returns>The response checks.</returns>
    [Test]
    [Arguments(HttpStatusCode.Unauthorized, "credentials")]
    [Arguments(HttpStatusCode.Forbidden, "permission")]
    [Arguments(HttpStatusCode.NotFound, "endpoint")]
    [Arguments(HttpStatusCode.TooManyRequests, "limiting requests")]
    [Arguments(HttpStatusCode.ServiceUnavailable, "unavailable")]
    [Arguments(HttpStatusCode.BadRequest, "could not complete")]
    [Arguments(HttpStatusCode.Continue, "could not complete")]
    [Arguments(HttpStatusCode.MultipleChoices, "could not complete")]
    public async Task HttpErrorDescribesOperationAndStatus(HttpStatusCode status, string hint)
    {
        using var response = new HttpResponseMessage(status) { Content = new StringContent("private response") };
        var error = await Assert.ThrowsAsync<ProviderRequestException>(async () => _ = await ProviderHttp.ReadBytesAsync(response, Operation, CancellationToken.None));
        await Assert.That(error!.StatusCode).IsEqualTo(status);
        await Assert.That(error.Message).Contains(hint);
        await Assert.That(error.Message).Contains(Operation);
        await Assert.That(error.Message).DoesNotContain("private response");
    }

    /// <summary>Checks rejection of empty tokens and malformed JSON without exposing the response.</summary>
    /// <returns>The response checks.</returns>
    [Test]
    public async Task OAuthRequiresTokenAndValidJson()
    {
        using var http = new StubHttp { { Route.Post(TokenPath), Reply.Json("{}") } };
        var missing = await Assert.ThrowsAsync<ProviderRequestException>(
            async () => _ = await OAuthTokenClient.RequestAsync(http.ToSettings(), new("https://test.invalid/token"), [], TimeProvider.System, CancellationToken.None));
        await Assert.That(missing!.Message).Contains("no access_token");
        using var invalid = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{") };
        var malformed = await Assert.ThrowsAsync<ProviderRequestException>(
            async () => _ = await ProviderHttp.ReadJsonAsync(invalid, OAuthJsonContext.Default.OAuthTokenResponse, Operation, CancellationToken.None));
        await Assert.That(malformed!.Message).Contains("invalid JSON");
    }

    /// <summary>Checks that an invalid endpoint is not echoed back to the terminal.</summary>
    /// <returns>The configuration check.</returns>
    [Test]
    public async Task KeyfactorRejectsInvalidEndpoint()
    {
        var settings = new ProviderSettings(new() { ["endpoint"] = "not an absolute URI" }, static _ => null);
        var error = Assert.Throws<ProviderConfigurationException>(() => _ = KeyfactorSignServerProvider.FromSettings(settings, new()));
        await Assert.That(error!.Message).IsEqualTo("Invalid Keyfactor SignServer endpoint. Check the configured URL.");
    }

    /// <summary>Checks buffering failures on the real Refit path, including disposal of the response and the retry decision.</summary>
    /// <param name="oversize">Whether the response exceeds the byte budget or fails while reading.</param>
    /// <returns>The transport checks.</returns>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public Task TokenTransportReportsUnreadableReplies(bool oversize) => VerifyUnreadableReplyAsync(oversize, "{}"u8.ToArray());

    /// <summary>Checks that a typed response with a long retry interval returns immediately without consuming a second request.</summary>
    /// <returns>The throttling checks.</returns>
    [Test]
    public Task TypedRetryHonorsServerWait() => VerifyServerWaitAsync(TimeSpan.FromMinutes(1), HttpStatusCode.TooManyRequests);

    /// <summary>Checks that only recoverable typed transport errors are retried.</summary>
    /// <param name="sizeLimit">Whether the local byte limit caused the failure.</param>
    /// <returns>The retry checks.</returns>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public Task TypedTransportRetriesConnectionButNotSizeLimit(bool sizeLimit) => VerifyTransportRetryAsync(sizeLimit, "transport");

    /// <summary>Checks a successful chain lookup with no certificate bytes.</summary>
    /// <param name="account">The account whose chain was requested.</param>
    /// <param name="token">The private bearer token for the request.</param>
    /// <returns>The certificate checks.</returns>
    internal static async Task VerifyEmptyChainAsync(string account, string token)
    {
        using var http = new StubHttp
        {
            { Route.Get($"/codesigningaccounts/{account}/certificateprofiles/profile/sign/certchain"), Reply.From(static (_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))) },
        };
        var options = new AzureArtifactSigningOptions(new(TestOrigin), account, "profile");
        var failure = await Assert.ThrowsAsync<ProviderRequestException>(
            async () => _ = await AzureArtifactSigningRequests.GetCertificateChainAsync(http.ToSettings(), options, token, CancellationToken.None));
        await Assert.That(failure!.Message).Contains("empty certificate chain");
        await Assert.That(failure.Message).DoesNotContain(token);
    }

    /// <summary>Checks response ownership on both rejection before reading and failure during reading.</summary>
    /// <param name="oversize">Whether the declared size exceeds the limit.</param>
    /// <param name="body">The underlying response bytes.</param>
    /// <returns>The transport checks.</returns>
    internal static async Task VerifyUnreadableReplyAsync(bool oversize, byte[] body)
    {
        var stream = new MemoryStream(body);
        using var content = new StreamContent(stream);
        if (oversize)
        {
            content.Headers.ContentLength = ProviderResponseLimitHandler.MaxResponseBytes + 1L + body.Length;
        }
        else
        {
            await stream.DisposeAsync();
        }

        using var http = new StubHttp { { Route.Post(TokenPath), Reply.From((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content })) } };
        var settings = ProviderHttp.CreateSettings(OAuthJsonContext.Default, http.ToSettings());
        var api = RestService.ForGenerated<IOAuthTokenApi>(TestOrigin, settings);
        using var response = await api.RequestTokenAsync("token", [], CancellationToken.None);
        var error = Assert.Throws<ProviderRequestException>(() => _ = ProviderHttp.Unwrap(response, Operation));
        await Assert.That(error!.Message).Contains(oversize ? "16 MiB" : "no response");
        await Assert.That(stream.CanRead).IsFalse();
    }

    /// <summary>Checks that server delays exceeding the client's ceiling do not trigger further requests.</summary>
    /// <param name="delay">The requested retry delay.</param>
    /// <param name="status">The transient failure.</param>
    /// <returns>The retry checks.</returns>
    internal static async Task VerifyServerWaitAsync(TimeSpan delay, HttpStatusCode status)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, TestOrigin);
        using var throttled = new HttpResponseMessage(status) { RequestMessage = request };
        throttled.Headers.RetryAfter = new(delay);
        using var response = new ApiResponse<string>(throttled, null, new());
        var attempts = 0;
        using var result = await ProviderRetry.ExecuteAsync(
            _ =>
            {
                attempts++;
                return Task.FromResult<IApiResponse<string>>(response);
            },
            ProviderRetryOptions.FastTest,
            TimeProvider.System,
            CancellationToken.None);
        await Assert.That(attempts).IsEqualTo(1);
        var error = Assert.Throws<ProviderRequestException>(() => _ = ProviderHttp.Unwrap(result, Operation));
        await Assert.That(error!.StatusCode).IsEqualTo(status);
        attempts = 0;
        using var raw = await ProviderRetry.ExecuteHttpAsync(
            _ =>
            {
                attempts++;
                var retry = new HttpResponseMessage(status);
                retry.Headers.RetryAfter = new(delay);
                return Task.FromResult(retry);
            },
            ProviderRetryOptions.FastTest,
            TimeProvider.System,
            CancellationToken.None);
        await Assert.That(raw.StatusCode).IsEqualTo(status);
        await Assert.That(attempts).IsEqualTo(1);
        attempts = 0;
        const int attemptsUntilSuccess = 3;
        using var recovered = await ProviderRetry.ExecuteHttpAsync(
            _ =>
            {
                attempts++;
                var retry = new HttpResponseMessage(attempts < attemptsUntilSuccess ? status : HttpStatusCode.OK);
                if (attempts == 1)
                {
                    retry.Headers.Add("retry-after-ms", "1");
                }

                return Task.FromResult(retry);
            },
            ProviderRetryOptions.FastTest,
            TimeProvider.System,
            CancellationToken.None);
        await Assert.That(recovered.StatusCode).IsEqualTo(HttpStatusCode.OK);
        await Assert.That(attempts).IsEqualTo(attemptsUntilSuccess);
    }

    /// <summary>Checks that the transport retry decision depends on the cause, not the rendered message.</summary>
    /// <param name="sizeLimit">Whether the cause is a non-retryable size violation.</param>
    /// <param name="detail">The transport error message.</param>
    /// <returns>The retry checks.</returns>
    internal static async Task VerifyTransportRetryAsync(bool sizeLimit, string detail)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, TestOrigin);
        Exception cause = sizeLimit ? new ProviderRequestException(detail) : new HttpRequestException(detail);
        var error = new ApiRequestException(request, HttpMethod.Get, new(), cause);
        var calls = 0;
        using var result = await ProviderRetry.ExecuteAsync(
            _ =>
            {
                calls++;
                IApiResponse<string> reply = calls == 1
                    ? new ApiResponse<string>(request, null, null, new(), error)
                    : new ApiResponse<string>(new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request }, "ok", new());
                return Task.FromResult(reply);
            },
            ProviderRetryOptions.FastTest,
            TimeProvider.System,
            CancellationToken.None);
        await Assert.That(calls - 1).IsEqualTo(sizeLimit ? 0 : 1);
        await Assert.That(result.IsSuccessfulWithContent).IsEqualTo(!sizeLimit);
    }
}
