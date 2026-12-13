// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Refit.Testing;
using SafeSign.Providers.Csc;
using SafeSign.Providers.Shared;
using SafeSign.Providers.SslCom;
using SafeSign.Signing;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Providers.Tests;

/// <summary>Checks incomplete replies at each stage of the CSC protocol and SSL.com's implementation.</summary>
public sealed class CscResponseTests
{
    /// <summary>Checks the difference between an absent authorization and an unusable signing response.</summary>
    /// <returns>The protocol checks.</returns>
    [Test]
    public Task AuthorizationAndSignatureAreRequired() => VerifyRepliesAsync("fixture", "digest"u8.ToArray());

    /// <summary>Checks incomplete authorization, empty signatures, and references to certificates that do not exist.</summary>
    /// <param name="marker">A temporary credential id and marker.</param>
    /// <param name="payload">The data to sign.</param>
    /// <returns>The response checks.</returns>
    internal static async Task VerifyRepliesAsync(string marker, byte[] payload)
    {
        using var key = EphemeralSigningKeys.CreateP256();
        var certRequest = new CertificateRequest("CN=CSC Test", key, HashAlgorithmName.SHA256);
        var now = TimeProvider.System.GetUtcNow();
        using var cert = certRequest.CreateSelfSigned(now, now.AddDays(1));
        var encoded = Convert.ToBase64String(cert.RawData);
        using var http = new StubHttp();
        var origin = new Uri("https://csc.invalid/");
        var options = new CscOptions(origin, marker, marker) { CertificateFile = string.Empty, Otp = string.Empty, TotpSecret = string.Empty, Sad = string.Empty };
        await Assert.That(options.ToString()).Contains(origin.Host);
        var csc = new CscProvider(http.ToSettings(), options, TimeProvider.System);
        var ssl = SslComRequests.CreateApi(http.ToSettings(), origin);
        var request = new SignDigestRequest(SHA256.HashData(payload), HashAlgorithmName.SHA256);
        var token = CancellationToken.None;
        http.Add(Route.Post("/oauth2/token"), Reply.Json($$"""{"access_token":"{{marker}}","expires_in":3600}"""));
        var login = new SslComESignerProvider(new(marker, "unused", Username: "user", Password: marker), new(http.ToSettings(), TimeProvider.System));
        await Assert.That(await login.GetAccessTokenAsync(token)).IsEqualTo(marker);
        foreach (var incomplete in new[] { "{}", """{"cert":{}}""", """{"cert":{"certificates":[]}}""" })
        {
            http.Add(Route.Post("/credentials/info"), Reply.Json(incomplete));
            var missing = await Assert.ThrowsAsync<ProviderRequestException>(async () => _ = await csc.GetCertificateAsync(token));
            await Assert.That(missing!.Message).Contains("returned no certificates");
        }

        http.Add(Route.Post("/credentials/info"), Reply.Json($$$"""{"cert":{"certificates":["{{{encoded}}}"]}}"""));
        var certificate = await csc.GetCertificateAsync(token);
        await Assert.That(certificate.Certificate.Thumbprint).IsEqualTo(cert.Thumbprint);
        (string Body, bool Authorize)[] replies =
        [
            ("{}", true), ("""{"SAD":""}""", true), ("{}", false),
            ("""{"signatures":[]}""", false), ("""{"signatures":[""]}""", false), ("""{"signatures":[null]}""", false),
        ];
        foreach (var isSsl in new[] { false, true })
        {
            var prefix = isSsl ? "/csc/v0" : string.Empty;
            foreach (var (body, authorize) in replies)
            {
                http.Add(Route.Post($"{prefix}/credentials/authorize"), Reply.Json(authorize ? body : $$"""{"SAD":"{{marker}}"}"""));
                if (!authorize)
                {
                    http.Add(Route.Post($"{prefix}/signatures/signHash"), Reply.Json(body));
                }

                var error = await Assert.ThrowsAsync<ProviderRequestException>(async () =>
                {
                    _ = isSsl
                        ? await SslComRequests.SignAsync(ssl, new(marker, "unused", Otp: marker), marker, PublicKeyKind.Ecdsa, request, new(TimeProvider.System, ProviderRetryOptions.FastTest), token)
                        : await csc.SignDigestAsync(request, token);
                });
                await Assert.That(error!.Message).Contains(authorize ? "SAD" : "signature");
                await Assert.That(error.Message).DoesNotContain(marker);
            }
        }

        await http.VerifyAllCalledAsync();
    }
}
