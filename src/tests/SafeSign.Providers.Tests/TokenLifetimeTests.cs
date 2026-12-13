// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using SafeSign.Providers.Shared;

namespace SafeSign.Providers.Tests;

/// <summary>Checks the OAuth refresh margin and diagnostic redaction.</summary>
public sealed class TokenLifetimeTests
{
    /// <summary>Checks exact expiration boundaries, including the minimum representable expiration date.</summary>
    /// <param name="seconds">The remaining lifetime in seconds.</param>
    /// <param name="usable">Whether the token can still be sent.</param>
    /// <returns>The token checks.</returns>
    [Test]
    [Arguments(0, false)]
    [Arguments(59, false)]
    [Arguments(60, false)]
    [Arguments(61, true)]
    public async Task MinimumExpiryRequiresFullRefreshMargin(int seconds, bool usable)
    {
        const int markerLength = 32;
        var marker = RandomNumberGenerator.GetHexString(markerLength);
        var now = DateTimeOffset.MinValue;
        var value = new CachedAccessToken(marker, now.AddSeconds(seconds), marker);
        await Assert.That(value.IsUsable(now)).IsEqualTo(usable);
        await Assert.That(value.ToString()).DoesNotContain(marker);
        await Assert.That(default(CachedAccessToken).IsUsable(now)).IsFalse();
        await Assert.That(new CachedAccessToken(string.Empty, DateTimeOffset.MaxValue).IsUsable(now)).IsFalse();
    }
}
