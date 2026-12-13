// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Refit.Testing;
using SafeSign.Providers.DigiCert;
using SafeSign.Providers.Shared;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Providers.Tests;

/// <summary>Checks certificate selection and optional account, chain and keypair fields.</summary>
public sealed class KeyLockerLookupTests
{
    /// <summary>The remote certificate lookup path.</summary>
    private const string Lookup = "/signingmanager/api/v1/certificates";

    /// <summary>Checks that missing ids fail before signing and that an explicit keypair is honored.</summary>
    /// <returns>The lookup checks.</returns>
    [Test]
    public Task IncompleteRecordsCannotSelectTheWrongKey() => VerifySelectionAsync("example");

    /// <summary>Exercises the real JSON parser, certificate loader, and keypair sign route.</summary>
    /// <param name="marker">The account and keypair identifier.</param>
    /// <returns>The response checks.</returns>
    internal static async Task VerifySelectionAsync(string marker)
    {
        using var key = EphemeralSigningKeys.CreateP256();
        var now = TimeProvider.System.GetUtcNow();
        var request = new CertificateRequest($"CN={marker}", key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(now, now.AddDays(1));
        var base64 = Convert.ToBase64String(certificate.RawData);
        using var http = new StubHttp();
        var options = new DigiCertKeyLockerOptions(marker) { CertificateAlias = marker, CertificateFile = string.Empty, KeypairId = string.Empty };
        var provider = new DigiCertKeyLockerProvider(http.ToSettings(), options, TimeProvider.System);
        foreach (var keypair in new[] { "null", "{}", """{"id":" "}""" })
        {
            http.Add(Route.Get(Lookup), Reply.Json($$"""{"items":[null,{},{"cert":"","status":"ACTIVE"},{"cert":"{{base64}}","keypair":{{keypair}}}]}"""));
            var missing = await Assert.ThrowsAsync<ProviderRequestException>(async () => _ = await provider.GetCertificateAsync(CancellationToken.None));
            await Assert.That(missing!.Message).Contains("no keypair id");
        }

        foreach (var (chain, account) in new[] { ("null", "null"), ("[]", "{}"), ("[null,{},{}]", $$"""{"id":"{{marker}}"}""") })
        {
            var item = $$"""{"cert":"{{base64}}","chain":{{chain}},"account":{{account}}}""";
            http.Add(Route.Get(Lookup), Reply.Json($$"""{"items":[{{item}},{"cert":"not-the-first-certificate"}]}"""));
            var explicitKey = new DigiCertKeyLockerProvider(http.ToSettings(), options with { KeypairId = marker }, TimeProvider.System);
            var selected = await explicitKey.GetCertificateAsync(CancellationToken.None);
            await Assert.That(selected.Certificate.Thumbprint).IsEqualTo(certificate.Thumbprint);
            if (account is "null" or "{}")
            {
                http.Add(Route.Get($"/signingmanager/api/v1/keypairs/{marker}"), Reply.Json("""{"account":{"id":""}}"""));
            }

            http.Add(Route.Post($"/signingmanager/api/v1/keypairs/{marker}/sign"), Reply.Json("{}"));
            var failed = await Assert.ThrowsAsync<ProviderRequestException>(async () =>
                _ = await explicitKey.SignDigestAsync(new(SHA256.HashData(certificate.RawData), HashAlgorithmName.SHA256), CancellationToken.None));
            await Assert.That(failed!.Message).Contains("no signature");
        }

        await http.VerifyAllCalledAsync();
    }
}
