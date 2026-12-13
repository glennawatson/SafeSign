// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Refit;
using SafeSign.Providers;
using SafeSign.Providers.Shared;

namespace SafeSign.Tests;

/// <summary>Verifies diagnostic classification and terminal output through the sign command.</summary>
public sealed class SigningDiagnosticTests
{
    /// <summary>A path never opened during validation.</summary>
    private const string UnusedPath = "unused";

    /// <summary>A transport detail that must not reach the console.</summary>
    private const string RemoteDetail = "hidden";

    /// <summary>The diagnostic line limit, excluding the error prefix and newline.</summary>
    private const int MaxLineLength = 1024;

    /// <summary>Supplies the exceptions that the CLI handles and their safe messages.</summary>
    /// <returns>Expected signing failures and diagnostic fragments.</returns>
    public static IEnumerable<Func<(Exception Error, string Hint)>> ExpectedErrors()
    {
        yield return static () => (new OperationCanceledException(), "timed out");
        yield return static () => (new OverflowException(), "supported range");
        yield return static () => (new AsnContentException(), "decode");
        yield return static () => (new JsonException(), "decode");
        yield return static () => (new HttpRequestException(HttpRequestError.ConfigurationLimitExceeded), "permitted size");
        yield return static () => (new HttpRequestException(RemoteDetail, null, HttpStatusCode.Forbidden), "HTTP 403");
        yield return static () => (new HttpRequestException(RemoteDetail), "connection");
        yield return static () => (new ArgumentException("bad argument"), "bad argument");
        yield return static () => (new InvalidOperationException("invalid operation"), "invalid operation");
        yield return static () => (new NotSupportedException("not supported"), "not supported");
        yield return static () => (new IOException("read failed"), "read failed");
        yield return static () => (new InvalidDataException("bad file"), "bad file");
        yield return static () => (new FormatException("bad format"), "bad format");
        yield return static () => (new CryptographicException("key unavailable"), "key unavailable");
        yield return static () => (new ProviderConfigurationException("configuration missing"), "configuration missing");
        yield return static () => (new ProviderRequestException("request failed"), "request failed");
        yield return static () => (new UnauthorizedAccessException("access denied"), "access denied");
    }

    /// <summary>Checks that expected failures are translated into a single actionable error.</summary>
    /// <param name="error">Failure raised during provider resolution.</param>
    /// <param name="hint">The expected diagnostic fragment.</param>
    /// <returns>The CLI checks.</returns>
    [Test]
    [MethodDataSource(nameof(ExpectedErrors))]
    public async Task ExpectedFailureHasActionableMessage(Exception error, string hint)
    {
        await using var output = new StringWriter();
        await using var diagnostics = new StringWriter();
        var result = await SafeSignCli.RunAsync(["sign", UnusedPath, "-p", "file"], output, diagnostics, new(), _ => throw error, CancellationToken.None);
        await Assert.That(result).IsEqualTo(1);
        await Assert.That(output.ToString()).IsEmpty();
        await Assert.That(diagnostics.ToString()).StartsWith("error: ");
        await Assert.That(diagnostics.ToString()).Contains(hint);
        await Assert.That(diagnostics.ToString()).DoesNotContain(RemoteDetail);
    }

    /// <summary>Checks that unexpected errors are not mistaken for configuration failures.</summary>
    /// <returns>The CLI checks.</returns>
    [Test]
    public async Task UnexpectedFailurePropagates()
    {
        var failure = new NotImplementedException();
        var actual = await Assert.ThrowsAsync<NotImplementedException>(
            () => SafeSignCli.RunAsync(["sign", UnusedPath, "-p", "file"], TextWriter.Null, TextWriter.Null, new(), _ => throw failure, CancellationToken.None));
        await Assert.That(actual).IsSameReferenceAs(failure);
    }

    /// <summary>Checks that protocol errors reveal only a safe local reason or a generic diagnostic.</summary>
    /// <param name="limit">Whether the request exceeded the local byte limit.</param>
    /// <returns>The diagnostic checks.</returns>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task RefitErrorsHideTransportDetails(bool limit)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://test.invalid");
        Exception inner = limit ? new ProviderRequestException("local size limit") : new IOException(RemoteDetail);
        var error = new ApiRequestException(request, HttpMethod.Get, new(), inner);
        await ExpectedFailureHasActionableMessage(error, limit ? "local size limit" : "endpoint and credentials");
    }

    /// <summary>Checks that invalid URLs and blank option names do not reveal their values.</summary>
    /// <param name="option">The option.</param>
    /// <param name="value">The invalid option value.</param>
    /// <param name="hint">The expected message fragment.</param>
    /// <returns>The command checks.</returns>
    [Test]
    [Arguments("--provider-option", " =private-value", "must not be empty")]
    [Arguments("--timestamp-url", "private-value", "absolute http")]
    [Arguments("--description-url", "file:///private-value", "absolute http")]
    public async Task InvalidOptionOmitsValue(string option, string value, string hint)
    {
        await using var diagnostics = new StringWriter();
        var result = await SafeSignCli.RunAsync(["sign", UnusedPath, "-p", "file", option, value], TextWriter.Null, diagnostics, CancellationToken.None);
        await Assert.That(result).IsEqualTo(1);
        await Assert.That(diagnostics.ToString()).Contains(hint);
        await Assert.That(diagnostics.ToString()).DoesNotContain("private-value");
    }

    /// <summary>Verifies the diagnostic length limit, control removal and terminal ellipsis.</summary>
    /// <returns>The CLI output checks.</returns>
    [Test]
    public async Task DiagnosticCannotWrapOrChangeTerminalState()
    {
        const string controls = "\r\n\u001b\u200e\u2028\u2029";
        var raw = controls + new string('z', MaxLineLength);
        await using var diagnostics = new StringWriter();
        var result = await SafeSignCli.RunAsync(["sign", UnusedPath, "-p", "file"], TextWriter.Null, diagnostics, new(), _ => throw new IOException(raw), CancellationToken.None);
        var expected = $"error: {new string(' ', controls.Length)}{new string('z', MaxLineLength - controls.Length - 1)}…{Environment.NewLine}";
        await Assert.That(result).IsEqualTo(1);
        await Assert.That(diagnostics.ToString()).IsEqualTo(expected);
    }
}
