// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Net;
using Refit.Testing;
using SafeSign.Providers.Certum;
using SafeSign.Providers.Shared;

namespace SafeSign.Providers.Tests;

/// <summary>Checks CAS redirects and task responses when optional transport metadata is absent.</summary>
public sealed class CertumProtocolTests
{
    /// <summary>Checks redirect fields, media types and delay bounds without waiting on a clock.</summary>
    /// <returns>The protocol checks.</returns>
    [Test]
    public Task OptionalMetadataHasSafeDefaults() => VerifyMetadataAsync("login", TimeSpan.MillisecondsPerSecond);

    /// <summary>Exercises both complete and incomplete transport metadata for a named task.</summary>
    /// <param name="marker">The unique task and authorization code.</param>
    /// <param name="delay">The suggested delay in milliseconds.</param>
    /// <returns>The metadata checks.</returns>
    internal static async Task VerifyMetadataAsync(string marker, long delay)
    {
        using var http = new StubHttp();
        var origin = new Uri("https://sign.invalid/");
        var options = new CertumOptions { Endpoint = origin, RetryOptions = ProviderRetryOptions.Default with { InitialDelay = TimeSpan.Zero, JitterRatio = 0 } };
        var api = http.CreateGeneratedClient<ICertumCloudSignApi>(origin.AbsoluteUri);
        var token = CancellationToken.None;
        using var request = new HttpRequestMessage();
        foreach (var transport in new[] { null, request })
        {
            using var login = new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = transport, Content = new StringContent(marker) };
            var page = await CertumRequests.FollowToLoginPageAsync(api, options, login, [], TimeProvider.System, token);
            await Assert.That(page.Html).IsEqualTo(marker);
            await Assert.That(page.LoginUri.AbsolutePath).IsEqualTo("/idp/oauth2.0/authorize");
            using var incomplete = new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = transport };
            await Assert.That(CertumRequests.TryExtractCodeFromResponse(incomplete, origin, out _, out var next)).IsFalse();
            await Assert.That(next).IsNull();
        }

        using var redirect = new HttpResponseMessage(HttpStatusCode.Redirect) { RequestMessage = request };
        request.RequestUri = new(origin, "?code=");
        redirect.Headers.Location = new($"?code={marker}", UriKind.Relative);
        await Assert.That(CertumRequests.TryExtractCodeFromResponse(redirect, origin, out var code, out _)).IsTrue();
        await Assert.That(code).IsEqualTo(marker);
        await Assert.That(CertumRequests.ParseQueryParameters(new(origin, $"?flag&={marker}"))).IsNull();
        using var task = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(System.Text.Encoding.UTF8.GetBytes(marker)) };
        var response = await CertumRequests.InspectTaskResponseAsync(task, origin, TimeProvider.System, token);
        await Assert.That(response.NextPoll).IsNull();
        await Assert.That(System.Text.Encoding.UTF8.GetString(response.Body)).IsEqualTo(marker);
        const int minimum = 200;
        const int maximum = 2000;
        foreach (var hint in new TimeSpan?[] { null, TimeSpan.FromMilliseconds(delay) })
        {
            var step = CertumRequests.ResolvePollStep(options, new(marker, hint));
            await Assert.That(step.Path).IsEqualTo(marker);
            await Assert.That(step.Delay.TotalMilliseconds).IsEqualTo(Math.Clamp(hint?.TotalMilliseconds ?? minimum, minimum, maximum));
        }
    }
}
