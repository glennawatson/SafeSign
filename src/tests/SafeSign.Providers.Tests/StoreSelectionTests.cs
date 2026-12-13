// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SafeSign.Providers.Shared;
using SafeSign.Providers.Store;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Providers.Tests;

/// <summary>Checks store key selection without changing the user's certificate store.</summary>
public sealed class StoreSelectionTests
{
    /// <summary>Checks that the selected key signs the request and a public-only match is skipped.</summary>
    /// <returns>The selection and signature checks.</returns>
    [Test]
    public Task SelectsMatchingPrivateKey() => VerifySelectionAsync("Example", "store payload"u8.ToArray());

    /// <summary>Checks optional selectors, both thumbprint algorithms, no match, and certificate caching.</summary>
    /// <param name="subject">The certificate common name.</param>
    /// <param name="payload">The message to sign.</param>
    /// <returns>The selection and signature checks.</returns>
    internal static async Task VerifySelectionAsync(string subject, byte[] payload)
    {
        using var key = EphemeralSigningKeys.CreateP256();
        var now = TimeProvider.System.GetUtcNow();
        var request = new CertificateRequest($"CN={subject}", key, HashAlgorithmName.SHA256);
        using var leaf = request.CreateSelfSigned(now.AddHours(-1), now.AddHours(1));
        using var publicOnly = X509CertificateLoader.LoadCertificate(leaf.RawData);
        var sha256 = leaf.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();
        const int hexDigitsPerByte = 2;
        var formatted = string.Join(": ", sha256.Chunk(hexDigitsPerByte).Select(static pair => new string(pair)));
        var msg = SHA256.HashData(payload);
        var noKey = Assert.Throws<ProviderConfigurationException>(() => LocalKeySigner.Sign(publicOnly, new(msg, HashAlgorithmName.SHA256)));
        await Assert.That(noKey!.Message).Contains("no RSA or ECDSA private key");
        await VerifyStoreOptionsAsync(subject);
        (X509StoreOptions Options, bool Match)[] cases =
        [
            (new(formatted), true),
            (new(leaf.Thumbprint, subject.ToLowerInvariant()), true),
            (new(string.Empty, subject), true),
            (new(null, string.Empty), true),
            (new(leaf.Thumbprint, "unrelated subject"), false),
            (new("00", subject), false),
        ];
        foreach (var (options, match) in cases)
        {
            var reads = 0;
            var provider = new X509StoreProvider(options, _ =>
            {
                reads++;
                return [publicOnly, leaf];
            });
            if (match)
            {
                var result = await provider.GetCertificateAsync(CancellationToken.None);
                await Assert.That(result.Certificate).IsSameReferenceAs(leaf);
                var signature = await provider.SignDigestAsync(new(msg, HashAlgorithmName.SHA256), CancellationToken.None);
                await Assert.That(key.VerifyHash(msg, signature, DSASignatureFormat.Rfc3279DerSequence)).IsTrue();
            }
            else
            {
                var error = await Assert.ThrowsAsync<ProviderConfigurationException>(async () => _ = await provider.GetCertificateAsync(CancellationToken.None));
                await Assert.That(error!.Message).Contains("CurrentUser/My");
            }

            await Assert.That(reads).IsEqualTo(1);
        }
    }

    /// <summary>Checks that explicit stores take precedence and invalid locations never fall back to a different store.</summary>
    /// <param name="subject">The requested certificate subject.</param>
    /// <returns>The store configuration checks.</returns>
    private static async Task VerifyStoreOptionsAsync(string subject)
    {
        var options = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["subject-name"] = subject };
        var settings = new ProviderSettings(options, static _ => null);
        await Assert.That(X509StoreProvider.ReadOptions(settings)).IsEqualTo(new(null, subject));
        options["store-name"] = subject;
        options["store-location"] = "localmachine";
        await Assert.That(X509StoreProvider.ReadOptions(settings)).IsEqualTo(new(null, subject, subject, StoreLocation.LocalMachine));
        foreach (var invalid in new[] { "9999", $"unknown-{subject}" })
        {
            options["store-location"] = invalid;
            var failure = Assert.Throws<ProviderConfigurationException>(() => X509StoreProvider.FromSettings(settings));
            await Assert.That(failure!.Message).Contains("CurrentUser or LocalMachine");
            await Assert.That(failure.Message).DoesNotContain(invalid);
        }
    }
}
