// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Globalization;
using System.Net;
using Refit;
using SafeSign.Providers.Shared;

namespace SafeSign.Providers.Tests;

/// <summary>Checks wire-level retry hints and how a transport failure consumes the retry budget.</summary>
public sealed class RetryContractTests
{
    /// <summary>Checks recovery, exhausted retries and cancellation for both transport adapters.</summary>
    /// <param name="typed">Whether to use Refit's typed response.</param>
    /// <param name="failures">How many initial attempts fail.</param>
    /// <param name="cancel">Whether cancellation arrives during the first failed attempt.</param>
    /// <returns>The attempt and result checks.</returns>
    [Test]
    [Arguments(true, 1, false)]
    [Arguments(false, 1, false)]
    [Arguments(true, 2, false)]
    [Arguments(false, 2, false)]
    [Arguments(true, 1, true)]
    [Arguments(false, 1, true)]
    public Task TransportFailuresConsumeBudget(bool typed, int failures, bool cancel) =>
        VerifyTransportAsync(typed, failures, 1, cancel);

    /// <summary>Checks parsed and raw representations with past, present and future hints.</summary>
    /// <param name="offset">Signed offset in seconds from the reference time.</param>
    /// <returns>The parsed interval checks.</returns>
    [Test]
    [Arguments(-1)]
    [Arguments(0)]
    [Arguments(1)]
    public Task RetryHeadersRespectPrecedence(int offset) => VerifyHeadersAsync(offset);

    /// <summary>Checks retry timing against the duration advertised by the server.</summary>
    /// <param name="offset">The server-supplied delay.</param>
    /// <returns>The parsed interval checks.</returns>
    internal static async Task VerifyHeadersAsync(int offset)
    {
        const string invalid = "invalid";
        const string retryAfter = "Retry-After";
        var now = DateTimeOffset.UnixEpoch;
        var date = now.AddSeconds(offset);
        var seconds = TimeSpan.FromSeconds(Math.Max(0, offset));
        var milliseconds = TimeSpan.FromMilliseconds(Math.Max(0, offset));
        var number = offset.ToString("+0;-0;+0", CultureInfo.InvariantCulture);
        using var response = new HttpResponseMessage();
        var headers = response.Headers;
        await Assert.That(ProviderRetry.TryGetRetryAfter(null, now)).IsNull();
        await Assert.That(headers.TryAddWithoutValidation("retry-after-ms", [invalid, number])).IsTrue();
        await Assert.That(ProviderRetry.TryGetRetryAfter(headers, now)).IsEqualTo(milliseconds);
        headers.Add("x-ms-retry-after-ms", invalid);
        await Assert.That(ProviderRetry.TryGetRetryAfter(headers, now)).IsEqualTo(milliseconds);
        headers.RetryAfter = new(date);
        await Assert.That(ProviderRetry.TryGetRetryAfter(headers, now)).IsEqualTo(seconds);
        headers.RetryAfter = new(TimeSpan.Zero);
        await Assert.That(ProviderRetry.TryGetRetryAfter(headers, now)).IsEqualTo(TimeSpan.Zero);
        headers.Clear();
        await Assert.That(headers.TryAddWithoutValidation(retryAfter, number)).IsTrue();
        await Assert.That(ProviderRetry.TryGetRetryAfter(headers, now)).IsEqualTo(seconds);
        headers.Clear();
        await Assert.That(headers.TryAddWithoutValidation(retryAfter, [invalid, date.ToString("O", CultureInfo.InvariantCulture)])).IsTrue();
        await Assert.That(ProviderRetry.TryGetRetryAfter(headers, now)).IsEqualTo(seconds);
        headers.Clear();
        await Assert.That(headers.TryAddWithoutValidation(retryAfter, invalid)).IsTrue();
        await Assert.That(ProviderRetry.TryGetRetryAfter(headers, now)).IsNull();
    }

    /// <summary>Checks that retrying stops on success, cancellation or exhaustion, whichever comes first.</summary>
    /// <param name="typed">Whether to use the Refit adapter.</param>
    /// <param name="failures">Number of unavailable responses.</param>
    /// <param name="budget">Number of allowed retries.</param>
    /// <param name="cancel">Whether the first failure cancels the operation.</param>
    /// <returns>The transport checks.</returns>
    internal static async Task VerifyTransportAsync(bool typed, int failures, int budget, bool cancel)
    {
        var attempts = 0;
        using var cancellation = new CancellationTokenSource();
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://retry.invalid");
        var options = ProviderRetryOptions.FastTest with { MaxRetries = budget };
        if (failures > budget || (cancel && failures > 0))
        {
            _ = await Assert.ThrowsAsync<HttpRequestException>(RunAsync);
        }
        else
        {
            await RunAsync();
        }

        await Assert.That(attempts).IsEqualTo(cancel ? 1 : Math.Min(failures, budget) + 1);

        async Task RunAsync()
        {
            if (typed)
            {
                using var result = await ProviderRetry.ExecuteAsync<string>(
                    async token =>
                    {
                        var message = await SendAsync(token);
                        return new ApiResponse<string>(message, "ok", new());
                    },
                    options,
                    TimeProvider.System,
                    cancellation.Token);
                await Assert.That(result.Content).IsEqualTo("ok");
            }
            else
            {
                using var result = await ProviderRetry.ExecuteHttpAsync(SendAsync, options, TimeProvider.System, cancellation.Token);
                await Assert.That(result.StatusCode).IsEqualTo(HttpStatusCode.OK);
            }
        }

        async Task<HttpResponseMessage> SendAsync(CancellationToken token)
        {
            await Assert.That(token).IsEqualTo(cancellation.Token);
            attempts++;
            if (attempts <= failures)
            {
                if (cancel)
                {
                    await cancellation.CancelAsync();
                }

                throw new HttpRequestException("Connection interrupted");
            }

            return new(HttpStatusCode.OK) { RequestMessage = request };
        }
    }
}
