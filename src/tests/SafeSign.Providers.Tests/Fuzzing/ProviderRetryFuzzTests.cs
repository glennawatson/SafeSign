// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;
using SafeSign.Providers.Shared;

namespace SafeSign.Providers.Tests.Fuzzing;

/// <summary>Checks ProviderRetry invariants with generated inputs.</summary>
public sealed class ProviderRetryFuzzTests
{
    /// <summary>The attempt index that exceeds the maximum delay cap.</summary>
    private const int CappedAttemptIndex = 5;

    /// <summary>The maximum backoff delay in milliseconds for test policies.</summary>
    private const int MaxDelayMs = 2000;

    /// <summary>Checks how server time offsets survive different retry header representations.</summary>
    /// <returns>The header checks.</returns>
    [Test]
    public Task WireHintsPreserveTheirUnits() =>
        Gen.Int[-MaxDelayMs, MaxDelayMs].SampleAsync(RetryContractTests.VerifyHeadersAsync, iter: 64);

    /// <summary>Checks the number of attempts and final result against a generated sequence of failed transports.</summary>
    /// <returns>The transport checks.</returns>
    [Test]
    public Task TransportStopsAtTheFirstTerminalEvent() =>
        Gen.Select(Gen.Bool, Gen.Int[0, CappedAttemptIndex], Gen.Int[0, CappedAttemptIndex], Gen.Bool)
            .SampleAsync(RetryContractTests.VerifyTransportAsync, iter: 64);

    /// <summary>Checks the backoff ceiling, including disabled and inverted delay ranges.</summary>
    [Test]
    public void BackoffStaysWithinTheConfiguredBudget()
    {
        var milliseconds = Gen.OneOf(Gen.Int[1, MaxDelayMs], Gen.OneOf(-1, 0));
        Gen.Select(milliseconds, milliseconds, Gen.Bool, Gen.Int[0, CappedAttemptIndex]).Sample(static (initial, maximum, hinted, attempt) =>
        {
            var options = ProviderRetryOptions.Default with { InitialDelay = TimeSpan.FromMilliseconds(initial), MaxDelay = TimeSpan.FromMilliseconds(maximum) };
            var actual = ProviderRetry.ComputeBackoffDelay(options, attempt, hinted ? options.InitialDelay : null);
            var poll = ProviderRetry.ComputePollDelay(options, hinted ? options.InitialDelay : null);
            var ceiling = TimeSpan.FromMilliseconds(Math.Max(0, maximum));
            return actual >= TimeSpan.Zero && actual <= ceiling && poll >= TimeSpan.Zero && poll <= ceiling;
        });
    }

    /// <summary>Checks remaining token lifetime at both ends of the clock's range.</summary>
    [Test]
    public void TokenUsabilityDependsOnRemainingLifetime() =>
        Gen.Select(Gen.Int[0, MaxDelayMs], Gen.Bool, Gen.Byte.Array[0, 16]).Sample(static (remaining, nearMinimum, bytes) =>
        {
            const int refreshMarginSeconds = 60;
            var expiry = nearMinimum ? DateTimeOffset.MinValue.AddSeconds(remaining) : DateTimeOffset.MaxValue;
            var now = expiry.AddSeconds(-remaining);
            var token = new CachedAccessToken(Convert.ToHexString(bytes), expiry);
            return token.IsUsable(now) == (bytes.Length != 0 && remaining > refreshMarginSeconds);
        });

    /// <summary>Checks that jitter never shortens a throttling interval that fits within the retry budget.</summary>
    [Test]
    public void ComputeBackoffDelay_RespectsGeneratedRetryWindows() =>
        Gen.Select(Gen.Int[1, MaxDelayMs], Gen.Int[0, MaxDelayMs], Gen.Int[0, CappedAttemptIndex]).Sample(static (floor, sample, attempt) =>
        {
            var options = ProviderRetryOptions.Default with { MaxDelay = TimeSpan.FromMilliseconds(MaxDelayMs) };
            var hint = TimeSpan.FromMilliseconds(floor);
            var actual = ProviderRetry.ComputeBackoffDelay(options, attempt, hint, (double)sample / MaxDelayMs);
            return actual >= hint && actual <= options.MaxDelay;
        });
}
