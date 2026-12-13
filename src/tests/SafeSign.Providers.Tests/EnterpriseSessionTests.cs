// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Refit.Testing;
using SafeSign.Providers.EncryptionConsulting;
using SafeSign.Providers.Fortanix;
using SafeSign.Providers.GaraSign;
using SafeSign.Providers.Shared;
using SafeSign.Providers.Venafi;
using SafeSign.Signing;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Providers.Tests;

/// <summary>Checks missing service credentials, non-terminal sign jobs, and separately configured certificates.</summary>
public sealed class EnterpriseSessionTests
{
    /// <summary>Checks empty and absent response fields at each stage without disclosing a credential.</summary>
    /// <returns>The service checks.</returns>
    [Test]
    public Task IncompleteRepliesCannotSign() => VerifyAsync("case", "document"u8.ToArray());

    /// <summary>Checks failure diagnostics for a real certificate and a generated digest.</summary>
    /// <param name="id">A service identifier.</param>
    /// <param name="message">The data to sign.</param>
    /// <returns>The provider checks.</returns>
    internal static async Task VerifyAsync(string id, byte[] message)
    {
        var token = CancellationToken.None;
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            using var key = EphemeralSigningKeys.CreateP256();
            var certRequest = new CertificateRequest($"CN={id}", key, HashAlgorithmName.SHA256);
            var now = TimeProvider.System.GetUtcNow();
            using var cert = certRequest.CreateSelfSigned(now, now.AddDays(1));
            var path = Path.Combine(directory.FullName, "signer.pem");
            await File.WriteAllTextAsync(path, cert.ExportCertificatePem(), token);
            var secret = $"private-{id}";
            var request = new SignDigestRequest(SHA256.HashData(message), HashAlgorithmName.SHA256);
            await VerifySessionsAsync(path, secret, request);
            await VerifyPollingAsync(path, secret, request);
            using var http = new StubHttp { { Route.Post("/vedhsm/api/getobjects"), Reply.Json($$"""{"Success":true,"Certificates":[{"KeyId":"{{id}}"},{"KeyId":"ignored"}]}""") } };
            var options = new VenafiOptions(new("https://venafi.invalid"), "label") { KeyId = string.Empty, CertificateFile = path, AccessToken = secret };
            var provider = new VenafiProvider(http.ToSettings(), options, TimeProvider.System);
            var loaded = await provider.GetCertificateAsync(token);
            await Assert.That(loaded.Certificate.Thumbprint).IsEqualTo(cert.Thumbprint);
            await http.VerifyAllCalledAsync();
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    /// <summary>Checks that none of the four authentication clients proceeds without its own token field.</summary>
    /// <param name="path">The public certificate file.</param>
    /// <param name="secret">The test service credential.</param>
    /// <param name="request">The request to sign.</param>
    /// <returns>The authentication checks.</returns>
    private static async Task VerifySessionsAsync(string path, string secret, SignDigestRequest request)
    {
        using var http = new StubHttp();
        var settings = http.ToSettings();
        var origin = new Uri("https://sign.invalid");
        var time = TimeProvider.System;
        foreach (var body in new[] { "{}", $$"""{"status":"SUCCESS","access_token":"","token":"","sessionToken":"","detail":"{{secret}}"}""" })
        {
            (ISigningProvider Provider, string Route, string Hint)[] cases =
            [
                (new FortanixDsmProvider(settings, new("key", path) { ApiKey = secret, AccessToken = string.Empty, Endpoint = origin }, time), "/sys/v1/session/auth", "no access token"),
                (new CodeSignSecureProvider(settings, new("cert") { Username = "user", Password = secret, Endpoint = origin }, time), "/api/auth/GetLoginToken/", "without returning a token"),
                (new VenafiProvider(settings, new(origin, "label") { Username = "user", Password = secret }, time), "/vedauth/authorize/oauth", "no access token"),
                (new GaraSignProvider(settings, new("key") { Endpoint = origin, ClientCertificateFile = path }, time), "/authenticate", "authentication failed"),
            ];
            foreach (var (provider, route, hint) in cases)
            {
                http.Add(Route.Post(route), Reply.Json(body));
                var error = await Assert.ThrowsAsync<ProviderRequestException>(async () => _ = await provider.SignDigestAsync(request, CancellationToken.None));
                await Assert.That(error!.Message).Contains(hint);
                await Assert.That(error.Message).DoesNotContain(secret);
            }
        }

        await http.VerifyAllCalledAsync();
    }

    /// <summary>Checks missing handles, expired polls, failed approvals and delayed completion.</summary>
    /// <param name="path">The public certificate.</param>
    /// <param name="secret">A test credential also returned as the service's operation handle.</param>
    /// <param name="request">The digest to sign.</param>
    /// <returns>The polling checks.</returns>
    private static async Task VerifyPollingAsync(string path, string secret, SignDigestRequest request)
    {
        using var http = new StubHttp();
        var pending = $$"""{"status":"IN_PROGRESS","requestId":"{{secret}}"}""";
        foreach (var (body, expire, hint) in new[]
        {
            ("""{"status":"IN_PROGRESS"}""", false, "without a requestId"), ("""{"status":"IN_PROGRESS","requestId":""}""", false, "without a requestId"),
            (pending, true, "timed out"), (pending, false, "approval status"),
        })
        {
            var options = new GaraSignOptions("key")
            {
                Endpoint = new("https://gara.invalid"),
                CertificateFile = path,
                SessionToken = secret,
                PollTimeout = expire ? TimeSpan.Zero : TimeSpan.FromMinutes(1),
                PollInterval = TimeSpan.FromMilliseconds(1),
            };
            var provider = new GaraSignProvider(http.ToSettings(), options, TimeProvider.System);
            http.Add(Route.Post("/sign"), Reply.Json(body));
            if (body == pending && !expire)
            {
                http.Add(Route.Post("/sign"), Reply.Json($$"""{"status":"FAILED","message":"{{secret}}"}"""));
            }

            var error = await Assert.ThrowsAsync<ProviderRequestException>(async () => _ = await provider.SignDigestAsync(request, CancellationToken.None));
            await Assert.That(error!.Message).Contains(hint);
            await Assert.That(error.Message).DoesNotContain(secret);
        }

        await http.VerifyAllCalledAsync();
    }
}
