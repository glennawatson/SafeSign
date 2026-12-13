// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Net;
using System.Security.Cryptography.X509Certificates;
using Refit;
using SafeSign.Providers.Shared;

namespace SafeSign.Providers.Tests;

/// <summary>Checks provider diagnostics independently of the signing service or the HTTP failure stage.</summary>
public sealed class HttpResponseContractTests
{
    /// <summary>Checks typed transport responses, remote status codes and explicit empty JSON replies.</summary>
    /// <returns>The HTTP checks.</returns>
    [Test]
    public Task ResponsesDoNotDiscloseRemoteDetails() => VerifyResponsesAsync("private-body");

    /// <summary>Checks what a caller can distinguish when a failure has no HTTP response.</summary>
    /// <returns>The exception checks.</returns>
    [Test]
    public Task FailureWithoutResponsePreservesCause() => VerifyExceptionsAsync("signing interrupted", HttpStatusCode.BadGateway);

    /// <summary>Checks the flags available on each supported platform.</summary>
    /// <returns>The key storage checks.</returns>
    [Test]
    public async Task KeyImportUsesPlatformSupportedFlags()
    {
        await Assert.That(ProviderHttp.GetKeyStorageFlags(true)).IsEqualTo(X509KeyStorageFlags.Exportable);
        await Assert.That(ProviderHttp.GetKeyStorageFlags(false)).IsEqualTo(X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
        await Assert.That(ProviderHttp.Pkcs12StorageFlags).IsEqualTo(ProviderHttp.GetKeyStorageFlags(OperatingSystem.IsMacOS()));
    }

    /// <summary>Checks that exception constructors preserve only the status, cause and message supplied.</summary>
    /// <param name="message">A caller-provided message.</param>
    /// <param name="status">A remote HTTP status.</param>
    /// <returns>The diagnostic checks.</returns>
    internal static async Task VerifyExceptionsAsync(string message, HttpStatusCode status)
    {
        var cause = new IOException(message);
        await Assert.That(new ProviderConfigurationException().InnerException).IsNull();
        await Assert.That(new ProviderRequestException().StatusCode).IsNull();
        var configuration = new ProviderConfigurationException(message, cause);
        await Assert.That(configuration.Message).IsEqualTo(message);
        await Assert.That(configuration.InnerException).IsSameReferenceAs(cause);
        var transport = new ProviderRequestException(message, cause);
        await Assert.That(transport.StatusCode).IsNull();
        await Assert.That(transport.InnerException).IsSameReferenceAs(cause);
        var response = new ProviderRequestException(message, status, cause);
        await Assert.That(response.Message).IsEqualTo(message);
        await Assert.That(response.StatusCode).IsEqualTo(status);
        await Assert.That(response.InnerException).IsSameReferenceAs(cause);
    }

    /// <summary>Checks successful, absent, oversized and failed typed replies with the real Refit response class.</summary>
    /// <param name="marker">A transport detail which must not reach the user.</param>
    /// <returns>The reply checks.</returns>
    internal static async Task VerifyResponsesAsync(string marker)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://sign.invalid/");
        var settings = new RefitSettings();
        using var ok = new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request };
        using var good = new ApiResponse<string>(ok, marker, settings);
        await Assert.That(ProviderHttp.Unwrap(good, "Sign")).IsEqualTo(marker);
        var io = new IOException(marker);
        var limit = new ProviderRequestException("response too large", io);
        (ApiExceptionBase? Error, string Hint)[] errors =
        [
            (null, "empty response"),
            (new UnclassifiedError(request, settings, io), "empty response"),
            (new ApiRequestException(request, request.Method, settings, io), "no response"),
            (new ApiRequestException(request, request.Method, settings, limit), limit.Message),
        ];
        foreach (var (cause, hint) in errors)
        {
            using var empty = new ApiResponse<string>(request, null, null, settings, cause);
            var failure = Assert.Throws<ProviderRequestException>(() => ProviderHttp.Unwrap(empty, "Sign"));
            await Assert.That(failure!.InnerException).IsSameReferenceAs(cause);
            await Assert.That(failure.Message).Contains(hint);
            await Assert.That(failure.Message).DoesNotContain(marker);
        }

        foreach (var status in new[] { HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden, HttpStatusCode.NotFound, HttpStatusCode.TooManyRequests, HttpStatusCode.ServiceUnavailable })
        {
            using var reply = new HttpResponseMessage(status) { RequestMessage = request, ReasonPhrase = marker };
            var apiError = await ApiException.Create(request, request.Method, reply, settings);
            foreach (var cause in new ApiExceptionBase?[] { null, apiError })
            {
                using var failed = new ApiResponse<string>(request, reply, null, settings, cause);
                var error = Assert.Throws<ProviderRequestException>(() => ProviderHttp.Unwrap(failed, "Sign"));
                await Assert.That(error!.StatusCode).IsEqualTo(status);
                await Assert.That(error.Message).Contains($"HTTP {(int)status}");
                await Assert.That(error.Message).DoesNotContain(marker);
            }
        }

        await CheckJsonFailuresAsync(marker);
    }

    /// <summary>Checks valid JSON null and invalid JSON without echoing the response.</summary>
    /// <param name="marker">A private server message.</param>
    /// <returns>The response checks.</returns>
    private static async Task CheckJsonFailuresAsync(string marker)
    {
        foreach (var (body, hint) in new[] { ("null", "empty reply"), ($"!{marker}", "invalid JSON") })
        {
            using var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) };
            var error = await Assert.ThrowsAsync<ProviderRequestException>(async () =>
                _ = await ProviderHttp.ReadJsonAsync(response, OAuthJsonContext.Default.OAuthTokenResponse, "Sign", CancellationToken.None));
            await Assert.That(error!.Message).Contains(hint);
            await Assert.That(error.Message).DoesNotContain(marker);
        }
    }

    /// <summary>A Refit error other than its HTTP response and transport subclasses.</summary>
    /// <param name="request">The original request.</param>
    /// <param name="settings">The client configuration.</param>
    /// <param name="inner">The local failure.</param>
    private sealed class UnclassifiedError(HttpRequestMessage request, RefitSettings settings, Exception inner) : ApiExceptionBase(request, request.Method, settings, inner);
}
