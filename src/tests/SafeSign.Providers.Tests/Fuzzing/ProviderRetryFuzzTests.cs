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
