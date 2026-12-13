// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace SafeSign;

/// <summary>Application entry point for the <c>safesign</c> command-line tool.</summary>
public static class Program
{
    /// <summary>Runs the <c>safesign</c> command-line application.</summary>
    /// <param name="args">The command-line arguments.</param>
    /// <returns>The process exit code.</returns>
    public static async Task<int> Main(string[] args)
    {
        using var cancellationSource = new CancellationTokenSource();
        var handler = CreateInterruptHandler(cancellationSource);
        Console.CancelKeyPress += handler;
        try
        {
            return await SafeSignCli.RunAsync(args, Console.Out, Console.Error, cancellationSource.Token).ConfigureAwait(false);
        }
        finally
        {
            Console.CancelKeyPress -= handler;
        }
    }

    /// <summary>Lets signing unwind and remove partial output instead of immediately terminating the process.</summary>
    /// <param name="source">The cancellation source of the running command.</param>
    /// <returns>The handler to register for the lifetime of the command.</returns>
    internal static ConsoleCancelEventHandler CreateInterruptHandler(CancellationTokenSource source) => (_, interrupt) =>
    {
        interrupt.Cancel = true;
        source.Cancel();
    };
}
