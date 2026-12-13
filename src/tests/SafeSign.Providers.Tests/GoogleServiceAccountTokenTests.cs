// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Refit.Testing;
using SafeSign.Providers.Google;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Providers.Tests;

/// <summary>Verifies JWT signatures and service account validation without using a Google account.</summary>
public sealed class GoogleServiceAccountTokenTests
{
    /// <summary>Checks default endpoint selection, JWT claims, and incomplete private key files.</summary>
    /// <returns>The account checks.</returns>
    [Test]
    public Task AssertionNamesTheDefaultTokenEndpoint() => VerifyAsync("signer", DateTimeOffset.UnixEpoch);

    /// <summary>Checks the JWT and account diagnostics against an independently verified payload.</summary>
    /// <param name="id">The generated key identifier.</param>
    /// <param name="now">The assertion time.</param>
    /// <returns>The token checks.</returns>
    internal static async Task VerifyAsync(string id, DateTimeOffset now)
    {
        var marker = $"private-{id}";
        foreach (var body in new[] { "null", "{}", $$"""{"client_email":"","private_key":"{{marker}}"}""", $$"""{"client_email":"{{id}}"}""", $$"""{"client_email":"{{id}}","private_key":""}""" })
        {
            var error = Assert.Throws<ProviderConfigurationException>(() => GoogleServiceAccountTokens.ReadKey(Encoding.UTF8.GetBytes(body)));
            await Assert.That(error!.Message).Contains("client_email and private_key");
            await Assert.That(error.Message).DoesNotContain(marker);
        }

        var malformed = Assert.Throws<ProviderConfigurationException>(() => GoogleServiceAccountTokens.ReadKey(Encoding.UTF8.GetBytes($"!{marker}")));
        await Assert.That(malformed!.Message).Contains("not valid JSON");
        await Assert.That(malformed.Message).DoesNotContain(marker);
        using var rsa = EphemeralSigningKeys.CreateRsa();
        var key = new GoogleServiceAccountKey($"{id}@example.invalid", rsa.ExportPkcs8PrivateKeyPem(), id, null);
        var jwt = GoogleServiceAccountTokens.CreateAssertion(key, now).Split('.');
        var data = Encoding.ASCII.GetBytes($"{jwt[0]}.{jwt[1]}");
        await Assert.That(rsa.VerifyData(data, Base64Url.DecodeFromChars(jwt[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)).IsTrue();
        using var claims = JsonDocument.Parse(Base64Url.DecodeFromChars(jwt[1]));
        await Assert.That(claims.RootElement.GetProperty("aud").GetString()).IsEqualTo("https://oauth2.googleapis.com/token");
        await Assert.That(claims.RootElement.GetProperty("iss").GetString()).IsEqualTo(key.ClientEmail);
        await Assert.That(claims.RootElement.GetProperty("iat").GetInt64()).IsEqualTo(now.ToUnixTimeSeconds());
        using var http = new StubHttp { { Route.Post("/token"), Reply.Json($$"""{"access_token":"{{marker}}","expires_in":3600}""") } };
        var result = await GoogleServiceAccountTokens.RequestAsync(http.ToSettings(), key, TimeProvider.System, CancellationToken.None);
        await Assert.That(result.Value).IsEqualTo(marker);
        await http.VerifyAllCalledAsync();
    }
}
