// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using SafeSign.Providers;
using SafeSign.Providers.Shared;
using SafeSign.Signing;

namespace SafeSign.Tests;

/// <summary>Checks sign command validation, provider availability, cancellation and resource ownership.</summary>
public sealed class SignRunnerContractTests
{
    /// <summary>Checks validation order and resource release on command failure.</summary>
    /// <param name="scenario">The operation to run.</param>
    /// <returns>The command checks.</returns>
    [Test]
    [Arguments("no-inputs")]
    [Arguments("multiple-outputs")]
    [Arguments("planned")]
    [Arguments("no-factory")]
    [Arguments("canceled")]
    [Arguments("unavailable")]
    public Task SigningFailuresAreActionable(string scenario) => VerifyAsync(scenario, "sample", "SHA-512");

    /// <summary>Runs against a fresh catalog without changing the globally registered providers.</summary>
    /// <param name="scenario">The operation to run.</param>
    /// <param name="path">A user-controlled path and service route segment.</param>
    /// <param name="digest">The selected algorithm spelling.</param>
    /// <returns>The result, diagnostic and disposal checks.</returns>
    internal static async Task VerifyAsync(string scenario, string path, string digest)
    {
        using var cancellation = new CancellationTokenSource();
        var disposed = 0;
        var selected = false;
        string[] files = scenario switch
        {
            "no-inputs" => [],
            "multiple-outputs" => [path, path],
            _ => [path],
        };
        var expected = scenario switch
        {
            "no-inputs" => "At least one file",
            "multiple-outputs" => "single file",
            "planned" or "no-factory" => "not available",
            "canceled" => "Signing was canceled.",
            _ => "certificate unavailable",
        };
        var descriptor = new ProviderDescriptor(
            "test",
            "Test provider",
            scenario == "planned" ? ProviderStatus.Planned : ProviderStatus.Working,
            "Test configuration",
            scenario == "no-factory" ? null : (_, _) => new UnavailableProvider(() => disposed++));
        SignCommandInput input = new(files, descriptor.Name, [], path, digest, $"https://timestamp.invalid/{path}", digest, null, null);
        if (scenario == "canceled")
        {
            await cancellation.CancelAsync();
        }

        await using var diagnostics = new StringWriter();
        await using var progress = new StringWriter();
        var result = await SignRunner.ExecuteWithCatalogAsync(input, new(), static _ => null, progress, diagnostics, Find, cancellation.Token);
        await Assert.That(result).IsEqualTo(SignRunner.ExitFailure);
        await Assert.That(diagnostics.ToString()).Contains(expected);
        await Assert.That(progress.ToString()).IsEmpty();
        await Assert.That(disposed).IsEqualTo(scenario is "canceled" or "unavailable" ? 1 : 0);
        await Assert.That(selected).IsEqualTo(scenario is not ("no-inputs" or "multiple-outputs"));

        ProviderDescriptor? Find(string name)
        {
            selected = true;
            return name == descriptor.Name ? descriptor : null;
        }
    }

    /// <summary>Fails before accessing a key, so cancellation and teardown can be observed.</summary>
    /// <param name="disposed">Observes each disposal.</param>
    private sealed class UnavailableProvider(Action disposed) : ISigningProvider, IDisposable
    {
        /// <inheritdoc/>
        public string Name => "test";

        /// <inheritdoc/>
        public ValueTask<SigningCertificate> GetCertificateAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            throw new ProviderRequestException("certificate unavailable");
        }

        /// <inheritdoc/>
        public ValueTask<byte[]> SignDigestAsync(SignDigestRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();

        /// <inheritdoc/>
        public void Dispose() => disposed();
    }
}
