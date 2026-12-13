// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SafeSign.Providers.Certum;
using SafeSign.Providers.Shared;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Providers.Tests;

/// <summary>Checks how SimplySign selects a virtual card and its certificate.</summary>
public sealed class CertumCardSelectionTests
{
    /// <summary>Checks card order, case-insensitive serial matching and rejection of missing or unknown identities.</summary>
    /// <returns>The card selection checks.</returns>
    [Test]
    public Task SelectsOnlyUsableSerials() => VerifyCardsAsync("Card-A", "Card-B");

    /// <summary>Checks SHA-1 and SHA-256 thumbprint selection for the same certificate.</summary>
    /// <returns>The fingerprint checks.</returns>
    [Test]
    public Task AcceptsBothFingerprintFormats() => VerifyFingerprintsAsync("SimplySign");

    /// <summary>Checks that valid cards retain their order and an explicit serial never falls back.</summary>
    /// <param name="first">The first distinct serial.</param>
    /// <param name="second">The second distinct serial.</param>
    /// <returns>The card selection checks.</returns>
    internal static async Task VerifyCardsAsync(string first, string second)
    {
        CertumCardInfo empty = new(null, null, null, false, null);
        CertumCardInfo[] cards = [empty, empty with { CardNumber = first }, empty with { CardNumber = string.Empty }, empty with { CardNumber = second }];
        foreach (var omitted in new string?[] { null, string.Empty })
        {
            await Assert.That(CertumRequests.GetCandidateCardSerials(cards, omitted).SequenceEqual([first, second])).IsTrue();
        }

        await Assert.That(CertumRequests.GetCandidateCardSerials(cards, second.ToLowerInvariant())).IsEquivalentTo([second]);
        _ = Assert.Throws<ProviderConfigurationException>(() => CertumRequests.GetCandidateCardSerials(cards, $"unknown:{first}"));
        _ = Assert.Throws<ProviderRequestException>(static () => CertumRequests.GetCandidateCardSerials([], null));
        _ = Assert.Throws<ProviderRequestException>(() => CertumRequests.GetCandidateCardSerials([empty], null));
    }

    /// <summary>Checks that fingerprint formatting does not change the certificate selected.</summary>
    /// <param name="subject">The certificate common name.</param>
    /// <returns>The fingerprint checks.</returns>
    internal static async Task VerifyFingerprintsAsync(string subject)
    {
        using var key = EphemeralSigningKeys.CreateP256();
        var now = TimeProvider.System.GetUtcNow();
        var request = new CertificateRequest($"CN={subject}", key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        const int pairLength = 2;
        foreach (var hex in new[] { certificate.Thumbprint, certificate.GetCertHashString(HashAlgorithmName.SHA256) })
        {
            var formatted = string.Join(" :-", hex.ToLowerInvariant().Chunk(pairLength).Select(static pair => new string(pair)));
            await Assert.That(CertumRequests.MatchesCertificateFingerprint(certificate, formatted)).IsTrue();
            var different = (hex[0] == '0' ? "1" : "0") + hex[1..];
            await Assert.That(CertumRequests.MatchesCertificateFingerprint(certificate, different)).IsFalse();
        }

        _ = Assert.Throws<ProviderConfigurationException>(() => CertumRequests.MatchesCertificateFingerprint(certificate, $"!{subject}"));
    }
}
