// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Net;
using Refit;
using Refit.Testing;
using SafeSign.Providers.Certum;
using SafeSign.Providers.Shared;

namespace SafeSign.Providers.Tests;

/// <summary>Checks who owns each HTTP response when the next CAS or task request fails.</summary>
public sealed class CertumResponseOwnershipTests
{
    /// <summary>The CAS authorization route.</summary>
    private const string AuthorizePath = "/idp/oauth2.0/authorize";

    /// <summary>Checks that post-login redirects stop at the limit and release every response.</summary>
    /// <returns>The redirect and ownership checks.</returns>
    [Test]
    public Task PostLoginRedirectLimitReleasesAllResponses() => VerifyRedirectLimitAsync("/next-hop");

    /// <summary>Checks both stages of CAS redirects and the signing service task loop.</summary>
    /// <param name="stage">The operation returning a response that points to a second request.</param>
    /// <returns>The lifetime checks.</returns>
    [Test]
    [Arguments("authorize")]
    [Arguments("login")]
    [Arguments("poll")]
    public async Task FailedNextRequestDisposesPreviousResponseOnce(string stage)
    {
        const string next = "/next";
        using var http = new StubHttp();
        var disposeCount = 0;
        var reply = Reply.From((_, _) => Task.FromResult<HttpResponseMessage>(CreateResponse(stage, next, () => disposeCount++)));
        if (stage == "poll")
        {
            http.Add(Route.Post("/card/v1/cards/tasks"), reply);
        }
        else if (stage == "login")
        {
            http.Add(Route.Get(AuthorizePath), Reply.Text("""<input type="hidden" name="execution" value="test"/>"""));
            http.Add(Route.Post("/idp/login"), reply);
        }
        else
        {
            http.Add(Route.Get(AuthorizePath), reply);
        }

        var countAtNextRequest = 0;
        http.Add(Route.Get(next), Reply.From((_, _) =>
        {
            countAtNextRequest = disposeCount;
            throw new InvalidOperationException("Transport stopped");
        }));
        var options = new CertumOptions { Email = "test@example.invalid", TotpSecret = TestOtp.CreateKey(), TaskPollDelay = TimeSpan.Zero, RetryOptions = ProviderRetryOptions.FastTest };
        if (stage == "poll")
        {
            _ = await Assert.ThrowsAsync<ApiRequestException>(async () =>
                _ = await CertumRequests.MaterializeCardAsync(http.ToSettings(), options, TestOtp.CreateKey(), TimeProvider.System, CancellationToken.None));
        }
        else
        {
            _ = await Assert.ThrowsAsync<ApiRequestException>(async () => _ = await CertumRequests.AcquireTokenAsync(http.ToSettings(), options, TimeProvider.System, CancellationToken.None));
        }

        await Assert.That(countAtNextRequest).IsEqualTo(1);
        await Assert.That(disposeCount).IsEqualTo(1);
        await http.VerifyAllCalledAsync();
    }

    /// <summary>Counts request and response lifetimes along a redirect cycle after login.</summary>
    /// <param name="next">The poll route in the Location header.</param>
    /// <returns>The lifetime checks.</returns>
    internal static async Task VerifyRedirectLimitAsync(string next)
    {
        const int maxRedirects = 20;
        using var http = new StubHttp();
        var disposed = 0;
        var requests = 0;
        var redirect = Reply.From((_, _) =>
        {
            requests++;
            return Task.FromResult<HttpResponseMessage>(CreateResponse("login", next, () => disposed++));
        });
        http.Add(Route.Get(AuthorizePath), Reply.Text("""<input type="hidden" name="execution" value="test"/>"""));
        http.Add(Route.Post("/idp/login"), redirect);
        for (var i = 0; i < maxRedirects; i++)
        {
            http.Add(Route.Get(next), redirect);
        }

        var options = new CertumOptions { Email = "test@example.invalid", TotpSecret = TestOtp.CreateKey(), RetryOptions = ProviderRetryOptions.FastTest };
        var failure = await Assert.ThrowsAsync<ProviderRequestException>(
            async () => _ = await CertumRequests.AcquireTokenAsync(http.ToSettings(), options, TimeProvider.System, CancellationToken.None));
        await Assert.That(failure!.Message).Contains($"{maxRedirects} redirects");
        await Assert.That(requests).IsEqualTo(maxRedirects + 1);
        await Assert.That(disposed).IsEqualTo(requests);
        await http.VerifyAllCalledAsync();
    }

    /// <summary>Creates a new response owned by the HTTP caller.</summary>
    /// <param name="stage">The service operation.</param>
    /// <param name="next">The next request path.</param>
    /// <param name="disposed">The observer for each disposal.</param>
    /// <returns>The simulated response.</returns>
    private static CountedResponse CreateResponse(string stage, string next, Action disposed)
    {
        var response = new CountedResponse(disposed);
        if (stage == "poll")
        {
            response.Content = new StringContent("""{"atom:link":"/next"}""");
        }
        else
        {
            response.StatusCode = HttpStatusCode.Redirect;
            response.Headers.Location = new(next, UriKind.Relative);
        }

        return response;
    }

    /// <summary>Counts disposal calls, even when the base response treats a second call as a no-op.</summary>
    /// <param name="disposed">The observer for each disposal.</param>
    private sealed class CountedResponse(Action disposed) : HttpResponseMessage
    {
        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            disposed();
            base.Dispose(disposing);
        }
    }
}
