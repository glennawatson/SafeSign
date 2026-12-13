// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Net;
using Refit.Testing;
using SafeSign.Providers.Certum;
using SafeSign.Providers.Shared;

namespace SafeSign.Providers.Tests;

/// <summary>Checks when an expired SimplySign refresh token can fall back to interactive CAS credentials.</summary>
public sealed class CertumRefreshTests
{
    /// <summary>The refresh grant endpoint.</summary>
    private const string TokenPath = "/idp/oauth2.0/accessToken";

    /// <summary>The CAS authorization endpoint.</summary>
    private const string AuthorizePath = "/idp/oauth2.0/authorize";

    /// <summary>Checks incomplete CAS settings and the first user-visible failure after a complete fallback.</summary>
    /// <returns>The refresh checks.</returns>
    [Test]
    public Task RefreshRequiresACompleteFallback() => VerifyRefreshAsync("sample");

    /// <summary>Checks request counts, diagnostics and refusal to submit credentials to a missing login form.</summary>
    /// <param name="suffix">A unique credential suffix.</param>
    /// <returns>The authentication checks.</returns>
    internal static async Task VerifyRefreshAsync(string suffix)
    {
        var marker = $"refresh-{suffix}";
        foreach (var (email, secret, code, fallback) in new (string? Email, string? Secret, string? Code, bool Fallback)[]
        {
            (null, null, null, false), (string.Empty, null, suffix, false), (suffix, null, null, false), (suffix, string.Empty, string.Empty, false),
            (suffix, null, suffix, true), (suffix, suffix, null, true),
        })
        {
            using var http = new StubHttp { { Route.Post(TokenPath), Reply.Status(HttpStatusCode.Unauthorized) } };
            if (fallback)
            {
                http.Add(Route.Get(AuthorizePath), Reply.Text($"<form>{suffix}</form>"));
            }

            var options = new CertumOptions { Email = email, TotpSecret = secret, OtpCode = code, RefreshToken = marker, RetryOptions = ProviderRetryOptions.FastTest };
            var failure = await Assert.ThrowsAsync<ProviderRequestException>(async () =>
                _ = await CertumRequests.AcquireTokenAsync(http.ToSettings(), options, string.Empty, TimeProvider.System, CancellationToken.None));
            await Assert.That(failure!.Message).Contains(fallback ? "expected sign-in form" : "HTTP 401");
            await Assert.That(failure.Message).DoesNotContain(marker);
            await http.VerifyAllCalledAsync();
        }

        using var empty = new StubHttp();
        var noToken = new CertumOptions { AccessToken = string.Empty, RefreshToken = string.Empty };
        _ = await Assert.ThrowsAsync<ProviderConfigurationException>(async () => _ = await CertumRequests.AcquireTokenAsync(empty.ToSettings(), noToken, TimeProvider.System, CancellationToken.None));
        await Assert.That(empty.Requests).IsEmpty();
        await VerifyPendingRefreshAsync(marker);
    }

    /// <summary>Checks a refresh that completes asynchronously and one canceled before the response arrives.</summary>
    /// <param name="marker">The unique refresh and access token.</param>
    /// <returns>The refresh checks.</returns>
    private static async Task VerifyPendingRefreshAsync(string marker)
    {
        using var http = new StubHttp();
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        http.Add(Route.Post(TokenPath), Reply.From(async (_, ct) =>
        {
            received.SetResult();
            await release.Task.WaitAsync(ct);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent($$"""{"access_token":"{{marker}}","expires_in":3600}""", System.Text.Encoding.UTF8, "application/json") };
        }));
        var options = new CertumOptions { Email = "user@example.invalid", OtpCode = marker, RefreshToken = marker };
        const int deadlineSeconds = 10;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(deadlineSeconds));
        var refresh = CertumRequests.AcquireTokenAsync(http.ToSettings(), options, TimeProvider.System, timeout.Token);
        await received.Task.WaitAsync(timeout.Token);
        release.SetResult();
        var cached = await refresh;
        await Assert.That(cached.Value).IsEqualTo(marker);
        await timeout.CancelAsync();
        _ = await Assert.ThrowsAsync<OperationCanceledException>(async () => _ = await CertumRequests.AcquireTokenAsync(http.ToSettings(), options, TimeProvider.System, timeout.Token));
        await http.VerifyAllCalledAsync();
    }
}
