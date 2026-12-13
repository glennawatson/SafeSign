// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;
using Refit;
using SafeSign.Formats;
using SafeSign.Providers;
using SafeSign.Providers.Shared;

namespace SafeSign.Tests.Fuzzing;

/// <summary>Checks SafeSignCli behavior with generated signing inputs.</summary>
public sealed class SafeSignCliFuzzTests
{
    /// <summary>Maximum payload length for generated signing cases.</summary>
    private const int MaxPayloadBytes = 4097;

    /// <summary>Number of generated cases per operation that creates real keys and files.</summary>
    private const int SigningCases = 8;

    /// <summary>The maximum number of UTF-16 characters in the diagnostic after the prefix.</summary>
    private const int MaxDiagnosticChars = 1024;

    /// <summary>Checks that repeated interrupts never bypass normal command cleanup.</summary>
    /// <returns>The cancellation checks.</returns>
    [Test]
    public Task ConsoleInterruptsCancelOnlyOnce() =>
        Gen.OneOf(ConsoleSpecialKey.ControlC, ConsoleSpecialKey.ControlBreak).Array[0, 16].SampleAsync(ConsoleInterruptTests.VerifyInterruptsAsync);

    /// <summary>Checks failed parsing and provider lookup with different input paths and option values.</summary>
    /// <returns>The diagnostic checks.</returns>
    [Test]
    public Task InvalidSettingsAreRejectedBeforeReadingTheFile()
    {
        return Gen.Byte.Array[1, 32].SampleAsync(CheckInvalidSettingsAsync, iter: SigningCases);

        static async Task CheckInvalidSettingsAsync(byte[] bytes)
        {
            var marker = Convert.ToHexString(bytes);
            (string[] Options, string Hint)[] cases =
            [
                (["-p", "file", "--hash", $"unknown-{marker}"], "Unsupported digest"),
                (["-p", "file", "-o", $" ={marker}"], "must not be empty"),
                (["-p", "file", "-t", marker], "absolute http"),
                (["-p", "file", "-u", $"ftp://invalid/{marker}"], "absolute http"),
                (["-p", $"provider-{marker}"], "safesign providers"),
            ];
            foreach (var (options, hint) in cases)
            {
                await using var stderr = new StringWriter();
                var exit = await SafeSignCli.RunAsync(["sign", $"file-{marker}", .. options], TextWriter.Null, stderr, CancellationToken.None);
                await Assert.That(exit).IsEqualTo(1);
                await Assert.That(stderr.ToString()).Contains(hint);
            }
        }
    }

    /// <summary>Checks that the real entry point handles help for every command without signing a file.</summary>
    /// <returns>The command exit checks.</returns>
    [Test]
    public Task ProgramAcceptsHelpOnEveryCommand() =>
        Gen.Select(Gen.OneOf("providers", "formats", "sign"), Gen.OneOf("-h", "--help")).SampleAsync(
            static async (command, help) => await Assert.That(await SafeSign.Program.Main([command, help])).IsEqualTo(0),
            iter: SigningCases,
            threads: 1);

    /// <summary>Checks that generated bad option values never appear in errors or progress output.</summary>
    /// <returns>The generated command checks.</returns>
    [Test]
    public Task InvalidProviderOptionDoesNotDiscloseItsValue() =>
        Gen.Byte.Array[1, MaxPayloadBytes].SampleAsync(static async payload =>
        {
            var value = Convert.ToHexString(payload);
            await using var stdout = new StringWriter();
            await using var stderr = new StringWriter();
            var result = await SafeSignCli.RunAsync(["sign", "unused", "-p", "file", "-o", $"={value}"], stdout, stderr, CancellationToken.None);
            await Assert.That(result).IsEqualTo(1);
            await Assert.That(stdout.ToString()).IsEmpty();
            await Assert.That(stderr.ToString()).Contains("position 1");
            await Assert.That(stderr.ToString()).DoesNotContain(value);
        });

    /// <summary>Checks terminal and redaction boundaries for exceptions raised while reading provider settings.</summary>
    /// <returns>The generated CLI checks.</returns>
    [Test]
    public Task CliBoundsDiagnosticAndPreservesExitStatus()
    {
        var errors = SigningDiagnosticTests.ExpectedErrors().ToArray();
        var kinds = Gen.OneOf("transport", "limit", "terminal", "provider");
        return Gen.Select(Gen.Int[0, errors.Length - 1], Gen.Byte.Array[1, MaxPayloadBytes], kinds).SampleAsync(async (index, bytes, kind) =>
        {
            var marker = $"sensitive-{Convert.ToHexString(bytes)}";
            var (cause, hint) = errors[index]();
            using var request = new HttpRequestMessage(HttpMethod.Get, "https://test.invalid");
            var error = kind switch
            {
                "transport" => new ApiRequestException(request, HttpMethod.Get, new(), new IOException(marker)),
                "limit" => new ApiRequestException(request, HttpMethod.Get, new(), new ProviderRequestException("local response limit")),
                "terminal" => new IOException($"\r\n\u001b\u200e\u2028\u2029{marker}"),
                _ => cause,
            };
            await using var stderr = new StringWriter();
            var code = await SafeSignCli.RunAsync(["sign", "unused", "-p", "file"], TextWriter.Null, stderr, new(), _ => throw error, CancellationToken.None);
            var line = stderr.ToString().TrimEnd('\r', '\n');
            await Assert.That(code).IsEqualTo(1);
            await Assert.That(line.Length <= "error: ".Length + MaxDiagnosticChars).IsTrue();
            await Assert.That(line.Any(char.IsControl)).IsFalse();
            if (kind != "terminal")
            {
                await Assert.That(line).DoesNotContain(marker);
            }

            if (ReferenceEquals(error, cause))
            {
                await Assert.That(line).Contains(hint);
            }
        });
    }

    /// <summary>Checks each listed format or provider against the catalog selected by a generated command.</summary>
    /// <returns>The generated listing checks.</returns>
    [Test]
    public Task CatalogListingsIncludeRegisteredNames() =>
        Gen.Bool.SampleAsync(static async listProviders =>
        {
            await using var stdout = new StringWriter();
            await using var stderr = new StringWriter();
            var result = await SafeSignCli.RunAsync([listProviders ? "providers" : "formats"], stdout, stderr, CancellationToken.None);
            var names = listProviders ? ProviderCatalog.All.Select(static p => p.Name) : FormatCatalog.All.Select(static f => f.Id);
            var lines = stdout.ToString().Split(Environment.NewLine);
            await Assert.That(result).IsEqualTo(0);
            await Assert.That(names.All(name => Array.Exists(lines, line => line.StartsWith($"{name} [", StringComparison.Ordinal)))).IsTrue();
            await Assert.That(stderr.ToString()).IsEmpty();
        });

    /// <summary>Verifies that <c>safesign sign</c> signs a PowerShell script using a local PFX certificate bundle.</summary>
    /// <returns>The generated signing checks.</returns>
    [Test]
    public Task SignSubcommand_WithFileProvider_SignsScriptFilesAndWritesOutput() =>
        Gen.Byte.Array[0, MaxPayloadBytes].SampleAsync(
            SafeSignCliTests.VerifySignSubcommandWithFileProviderSignsScriptFilesAndWritesOutputAsync,
            iter: SigningCases,
            threads: 1);
}
