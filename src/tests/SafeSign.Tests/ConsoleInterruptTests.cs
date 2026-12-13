// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Runtime.CompilerServices;

namespace SafeSign.Tests;

/// <summary>Checks how console interrupts cancel signing without forcing process termination.</summary>
public sealed class ConsoleInterruptTests
{
    /// <summary>Checks both interrupt keys the console can deliver.</summary>
    /// <param name="key">The interrupt key.</param>
    /// <returns>The cancellation checks.</returns>
    [Test]
    [Arguments(ConsoleSpecialKey.ControlC)]
    [Arguments(ConsoleSpecialKey.ControlBreak)]
    public Task InterruptCancelsTheOperation(ConsoleSpecialKey key) => VerifyInterruptsAsync([key, key]);

    /// <summary>Delivers a sequence of console events and checks that cancellation callbacks run once.</summary>
    /// <param name="keys">The key for each console event.</param>
    /// <returns>The cancellation checks.</returns>
    internal static async Task VerifyInterruptsAsync(ConsoleSpecialKey[] keys)
    {
        using var source = new CancellationTokenSource();
        var notifications = new StrongBox<int>();
        await using var registration = source.Token.UnsafeRegister(static state => ((StrongBox<int>)state!).Value++, notifications);
        var handler = SafeSign.Program.CreateInterruptHandler(source);
        foreach (var key in keys)
        {
            var args = CreateEvent(key);
            handler(null, args);
            await Assert.That(args.Cancel).IsTrue();
        }

        await Assert.That(notifications.Value).IsEqualTo(keys.Length == 0 ? 0 : 1);
    }

    /// <summary>Constructs the event arguments normally supplied by the console driver.</summary>
    /// <param name="key">The interrupt key delivered by the driver.</param>
    /// <returns>The console event.</returns>
    [UnsafeAccessor(UnsafeAccessorKind.Constructor)]
    private static extern ConsoleCancelEventArgs CreateEvent(ConsoleSpecialKey key);
}
