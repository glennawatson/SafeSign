// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NSubstitute;
using SafeSign.Formats.Vsix;
using SafeSign.Signing;
using SafeSign.Signing.Cms;

namespace SafeSign.Formats.Tests;

/// <summary>Checks signing provider validation and format selection.</summary>
public sealed partial class VsixFileSignerTests
{
    /// <summary>Requires both a VSIX extension and a ZIP header.</summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public Task Detection_RequiresExtensionAndMagic() => VerifyDetectionAsync();

    /// <summary>Fails transactionally for unsupported or mismatched signing settings.</summary>
    /// <param name="scenario">The failing signing configuration.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    [Arguments("hash")]
    [Arguments("ecdsa")]
    [Arguments("signature")]
    [Arguments("timestamp")]
    public Task InvalidSession_IsUnchanged(string scenario) => VerifySessionRejectionAsync(scenario);

    /// <summary>Checks public VSIX format selection without filesystem access.</summary>
    /// <returns>A task representing the asynchronous test.</returns>
    internal static async Task VerifyDetectionAsync()
    {
        var signer = new VsixFileSigner();
        await Assert.That(signer.Name).IsEqualTo("VSIX");
        await Assert.That(signer.CanSign(new("sample.VSIX", "PK\u0003\u0004"u8.ToArray()))).IsTrue();
        await Assert.That(signer.CanSign(new("sample.vsix", ReadOnlyMemory<byte>.Empty))).IsFalse();
        await Assert.That(signer.CanSign(new("sample.zip", "PK\u0003\u0004"u8.ToArray()))).IsFalse();
    }

    /// <summary>Checks invalid signing configurations without live signing accounts.</summary>
    /// <param name="scenario">The failing configuration.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    internal static async Task VerifySessionRejectionAsync(string scenario)
    {
        var folder = Directory.CreateTempSubdirectory("safesign-vsix-session-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            using var wrongProvider = new TestFormatSigningProvider();
            using var key = ECDsa.Create();
            var request = new CertificateRequest("CN=SafeSign VSIX EC Test", key, HashAlgorithmName.SHA256);
            var now = TimeProvider.System.GetUtcNow();
            using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
            var session = CreateInvalidSession(provider.CreateSession(), wrongProvider, certificate, scenario);
            var input = Path.Combine(folder.FullName, "sample.vsix");
            await CreateUnsignedAsync(input, [], relationships: false);
            var original = await File.ReadAllBytesAsync(input);
            await Assert.That(async () => await new VsixFileSigner().SignAsync(new(input, input, session), CancellationToken.None)).ThrowsException();
            await Assert.That(await File.ReadAllBytesAsync(input)).IsEquivalentTo(original);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Creates invalid session settings for deterministic refusal checks.</summary>
    /// <param name="session">The otherwise valid signing session.</param>
    /// <param name="wrongProvider">A signing provider with a different private key.</param>
    /// <param name="certificate">An unsupported ECDSA certificate.</param>
    /// <param name="scenario">The failing configuration.</param>
    /// <returns>The mutated signing session.</returns>
    private static SigningSession CreateInvalidSession(SigningSession session, ISigningProvider wrongProvider, X509Certificate2 certificate, string scenario)
    {
        var api = Substitute.For<IRfc3161TimestampApi>();
        _ = api.TimestampAsync(Arg.Any<string>(), Arg.Any<HttpContent>(), Arg.Any<CancellationToken>())
            .Returns(Task.FromException<HttpResponseMessage>(new HttpRequestException("Offline TSA failure")));
        return scenario switch
        {
            "hash" => session with { DigestAlgorithm = HashAlgorithmName.SHA1 },
            "ecdsa" => session with { Certificate = new(certificate, []) },
            "signature" => session with { Provider = wrongProvider },
            _ => session with { Timestamp = new(new("https://tsa.example.test/timestamp"), HashAlgorithmName.SHA256, api) },
        };
    }
}
