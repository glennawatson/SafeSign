// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Net;
using CsCheck;
using Refit.Testing;
using SafeSign.Providers.Shared;

namespace SafeSign.Providers.Tests.Fuzzing;

/// <summary>Checks remote response handling against HTTP semantics without contacting a signing service.</summary>
public sealed class ProviderDiagnosticsFuzzTests
{
    /// <summary>Largest generated HTTP body for each status check.</summary>
    private const int MaxBodyBytes = 257;

    /// <summary>Lowest standard HTTP status code.</summary>
    private const int FirstStatus = 100;

    /// <summary>Highest server error status.</summary>
    private const int LastStatus = 599;

    /// <summary>Checks raw and typed failure handling over generated status codes and response bodies.</summary>
    /// <returns>The generated checks.</returns>
    [Test]
    public Task RawReplyPreservesOnlySuccessBodies() =>
        Gen.Select(Gen.Int[FirstStatus, LastStatus], Gen.Byte.Array[0, MaxBodyBytes]).SampleAsync(static async (code, bytes) =>
        {
            using var response = new HttpResponseMessage((HttpStatusCode)code) { Content = new ByteArrayContent(bytes), ReasonPhrase = "private reason" };
            if (response.IsSuccessStatusCode)
            {
                var actual = await ProviderHttp.ReadBytesAsync(response, "Sign", CancellationToken.None);
                await Assert.That(actual.AsSpan().SequenceEqual(bytes)).IsTrue();
                return;
            }

            var error = await Assert.ThrowsAsync<ProviderRequestException>(async () => _ = await ProviderHttp.ReadBytesAsync(response, "Sign", CancellationToken.None));
            await Assert.That(error!.StatusCode).IsEqualTo((HttpStatusCode)code);
            await Assert.That(error.Message).StartsWith($"Sign (HTTP {code}): ");
            await Assert.That(error.Message).DoesNotContain("private reason");
        });

    /// <summary>Checks that generated malformed token replies never disclose their contents.</summary>
    /// <returns>The generated checks.</returns>
    [Test]
    public Task OAuthFailureNeverExposesTheBody() =>
        Gen.Select(Gen.Bool, Gen.Byte.Array[1, MaxBodyBytes]).SampleAsync(static async (validJson, bytes) =>
        {
            var marker = $"private-{Convert.ToHexString(bytes)}";
            var body = validJson ? $$"""{"error_description":"{{marker}}"}""" : marker;
            using var http = new StubHttp { { Route.Post("/token"), Reply.Json(body) } };
            var error = await Assert.ThrowsAsync<ProviderRequestException>(
                async () => _ = await OAuthTokenClient.RequestAsync(http.ToSettings(), new("https://test.invalid/token"), [], TimeProvider.System, CancellationToken.None));
            await Assert.That(error!.Message).Contains(validJson ? "no access_token" : "could not be read");
            await Assert.That(error.Message).DoesNotContain(marker);
        });
}
