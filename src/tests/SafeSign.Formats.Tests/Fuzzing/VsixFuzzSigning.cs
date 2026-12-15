// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography.X509Certificates;
using SafeSign.Formats.Vsix;
using SafeSign.Signing;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>Runs one generated package through the signer and records what happened.</summary>
internal static class VsixFuzzSigning
{
    /// <summary>The number of files a successful signature into a separate destination leaves.</summary>
    private const int InputAndOutput = 2;

    /// <summary>Signs a package into a separate destination that already exists, or over itself.</summary>
    /// <param name="package">The unsigned archive bytes.</param>
    /// <param name="session">The signing session.</param>
    /// <param name="certificate">The certificate that must verify a successful signature.</param>
    /// <param name="inPlace">Whether the destination is the input.</param>
    /// <param name="cancellationToken">Cancels the signing.</param>
    /// <returns>The outcome.</returns>
    internal static async Task<VsixAttempt> RunAsync(
        byte[] package,
        SigningSession session,
        X509Certificate2 certificate,
        bool inPlace,
        CancellationToken cancellationToken)
    {
        var folder = Directory.CreateTempSubdirectory("safesign-vsix-fuzz-");
        try
        {
            var input = Path.Combine(folder.FullName, "sample.vsix");
            var output = inPlace ? input : Path.Combine(folder.FullName, "signed.vsix");
            byte[] previous = [1];
            await File.WriteAllBytesAsync(input, package, CancellationToken.None);
            if (!inPlace)
            {
                await File.WriteAllBytesAsync(output, previous, CancellationToken.None);
            }

            Exception? failure = null;
            try
            {
                await new VsixFileSigner().SignAsync(new(input, output, session), cancellationToken);
            }
            catch (Exception exception)
            {
                failure = exception;
            }

            var after = await File.ReadAllBytesAsync(input, CancellationToken.None);
            var destination = await File.ReadAllBytesAsync(output, CancellationToken.None);
            var signed = failure is null ? destination : [];
            var problem = failure is null ? await VsixSignatureOracle.FindProblemAsync(output, certificate, CancellationToken.None) : null;
            return new(
                failure,
                (inPlace && failure is null) || after.AsSpan().SequenceEqual(package),
                inPlace || destination.AsSpan().SequenceEqual(previous),
                folder.GetFiles().Length,
                signed,
                problem);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Holds an attempt to the signer's contract: a verifiable output, or an expected error that changes nothing.</summary>
    /// <param name="attempt">The outcome.</param>
    /// <param name="inPlace">Whether the destination was the input.</param>
    /// <param name="expected">Whether a failure of this type is allowed.</param>
    /// <exception cref="InvalidOperationException">The contract was broken.</exception>
    internal static void Require(VsixAttempt attempt, bool inPlace, Func<Exception, bool> expected)
    {
        var files = inPlace ? 1 : InputAndOutput;
        if (attempt.Failure is { } failure)
        {
            RequireUntouched(attempt, files, failure, expected);
        }
        else if (attempt.Problem is not null || !attempt.InputUnchanged || attempt.Files != files)
        {
            throw new InvalidOperationException(attempt.Problem ?? "A successful signature changed the input or left files behind.");
        }
    }

    /// <summary>Gets whether a failure is one the signer may report for a bad package.</summary>
    /// <param name="exception">The failure.</param>
    /// <returns>True for invalid or unsupported packages.</returns>
    internal static bool IsPackageError(Exception exception) => exception is InvalidDataException or NotSupportedException;

    /// <summary>Checks that a failure was expected and left every file as it was.</summary>
    /// <param name="attempt">The outcome.</param>
    /// <param name="files">The files that should remain.</param>
    /// <param name="failure">The exception that escaped.</param>
    /// <param name="expected">Whether a failure of this type is allowed.</param>
    /// <exception cref="InvalidOperationException">The contract was broken.</exception>
    private static void RequireUntouched(VsixAttempt attempt, int files, Exception failure, Func<Exception, bool> expected)
    {
        if (!expected(failure))
        {
            throw new InvalidOperationException($"Unexpected {failure.GetType().Name}: {failure.Message}", failure);
        }

        if (!attempt.InputUnchanged || !attempt.DestinationUnchanged || attempt.Files != files)
        {
            throw new InvalidOperationException($"A failed signature changed files after {failure.GetType().Name}.", failure);
        }
    }
}
