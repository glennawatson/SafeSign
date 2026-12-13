// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Refit.Testing;
using SafeSign.Providers.DigiCert;
using SafeSign.Providers.EncryptionConsulting;
using SafeSign.Providers.Fortanix;
using SafeSign.Providers.GaraSign;
using SafeSign.Providers.Shared;
using SafeSign.Providers.SignPath;
using SafeSign.Providers.SignServer;
using SafeSign.Providers.Vault;
using SafeSign.Providers.Venafi;
using SafeSign.Signing;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Providers.Tests;

/// <summary>Checks provider ECDSA wire formats using a local public certificate and real signature verification.</summary>
public sealed class RemoteEcdsaSigningTests
{
    /// <summary>Checks a fixed-width P-256 signature that happens to begin with the DER sequence tag.</summary>
    /// <returns>The SignPath signature check.</returns>
    [Test]
    public async Task RawSignatureCanStartWithSequenceTag()
    {
        const string publicCertificate = """
            -----BEGIN CERTIFICATE-----
            MIIBNTCB26ADAgECAgkAgYLlZwFRrpIwCgYIKoZIzj0EAwIwHzEdMBsGA1UEAxMU
            U2lnblBhdGggdGVzdCB2ZWN0b3IwIBcNNzAwMTAxMDAwMDAwWhgPMjA3MDAxMDEw
            MDAwMDBaMB8xHTAbBgNVBAMTFFNpZ25QYXRoIHRlc3QgdmVjdG9yMFkwEwYHKoZI
            zj0CAQYIKoZIzj0DAQcDQgAE4EnFo+mNdS6ljsYFCbpuKRTlISlVhNf5ZG6xvcNK
            JJMtBhbUyGZWFf8Vfa4C6k4LxHnZzzZ3aUr4bub370sPbTAKBggqhkjOPQQDAgNJ
            ADBGAiEApFWhBGUUaq9dpiR7PsXBUnZIZf9Bt9eo16ktBFDA4Y0CIQDztDzS9KGK
            Dz/swhCTaLiXRtcJNWm60rvRqpAerAgVhQ==
            -----END CERTIFICATE-----
            """;
        const string raw = "MCSoAZ98+vziYtha+B+W1tFHiCr2sIFsuSGHD36hGsx9C6g784Fa4LQMnQ95dmZTzkOa2OcHiM3K+sFwUaI0hw==";
        using var cert = X509Certificate2.CreateFromPem(publicCertificate);
        await VerifyServiceAsync("signpath", cert, SHA256.HashData("signpath encoding test"u8), raw, true);
    }

    /// <summary>Checks a valid signature and the response when the same service omits it.</summary>
    /// <param name="service">The signing service.</param>
    /// <param name="der">Whether the service returns DER or P1363.</param>
    /// <returns>The signing checks.</returns>
    [Test]
    [Arguments("signpath", true)]
    [Arguments("signpath", false)]
    [Arguments("digicert", true)]
    [Arguments("fortanix", true)]
    [Arguments("venafi", false)]
    [Arguments("garasign", true)]
    [Arguments("codesignsecure", true)]
    [Arguments("signserver", true)]
    [Arguments("vault", true)]
    public Task ServiceSignsWithTheConfiguredKey(string service, bool der) => VerifyGeneratedAsync(service, der, "sample"u8.ToArray());

    /// <summary>Checks a successful response and a missing signature for the selected service.</summary>
    /// <param name="service">The signing service.</param>
    /// <param name="der">The service wire encoding.</param>
    /// <param name="message">The data to sign.</param>
    /// <returns>The signature checks.</returns>
    internal static async Task VerifyGeneratedAsync(string service, bool der, byte[] message)
    {
        using var key = EphemeralSigningKeys.CreateP256();
        var request = new CertificateRequest("CN=Remote ECDSA", key, HashAlgorithmName.SHA256);
        var now = TimeProvider.System.GetUtcNow();
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var digest = SHA256.HashData(message);
        var signature = key.SignHash(digest, der ? DSASignatureFormat.Rfc3279DerSequence : DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        await VerifyServiceAsync(service, certificate, digest, Convert.ToBase64String(signature), true);
        await VerifyServiceAsync(service, certificate, digest, string.Empty, false);
        if (service == "signpath")
        {
            await VerifyServiceAsync(service, certificate, digest, Convert.ToBase64String(digest), false);
        }
    }

    /// <summary>Supplies the service reply and verifies it against the original certificate.</summary>
    /// <param name="service">The signing service.</param>
    /// <param name="certificate">The expected certificate.</param>
    /// <param name="digest">The digest submitted for signing.</param>
    /// <param name="encoded">The service reply signature.</param>
    /// <param name="valid">Whether a signature is expected.</param>
    /// <returns>The service checks.</returns>
    private static async Task VerifyServiceAsync(string service, X509Certificate2 certificate, byte[] digest, string encoded, bool valid)
    {
        var folder = Directory.CreateTempSubdirectory();
        var token = CancellationToken.None;
        try
        {
            var path = Path.Combine(folder.FullName, "public.pem");
            await File.WriteAllTextAsync(path, certificate.ExportCertificatePem(), token);
            using var http = new StubHttp();
            var provider = CreateProvider(service, path, encoded, http);
            var fetched = await provider.GetCertificateAsync(token);
            using var leaf = fetched.Certificate;
            await Assert.That(leaf.HasPrivateKey).IsFalse();
            await Assert.That(leaf.Thumbprint).IsEqualTo(certificate.Thumbprint);
            var request = new SignDigestRequest(digest, HashAlgorithmName.SHA256);
            if (valid)
            {
                var signature = await provider.SignDigestAsync(request, token);
                using var verifier = certificate.GetECDsaPublicKey()!;
                await Assert.That(verifier.VerifyHash(digest, signature, DSASignatureFormat.Rfc3279DerSequence)).IsTrue();
            }
            else
            {
                var failure = await Assert.ThrowsAsync<ProviderRequestException>(async () => _ = await provider.SignDigestAsync(request, token));
                var hint = service switch
                {
                    "garasign" => "without returning signature bytes",
                    "codesignsecure" => "empty signature",
                    "signserver" => "did not include signature data",
                    "vault" => "did not include a signature",
                    _ => encoded.Length == 0 ? "no signature" : "does not match",
                };
                await Assert.That(failure!.Message).Contains(hint);
            }

            await http.VerifyAllCalledAsync();
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Sets up each service's endpoint, credential and response contract.</summary>
    /// <param name="service">The selected service.</param>
    /// <param name="path">The certificate file.</param>
    /// <param name="encoded">The reply bytes in Base64.</param>
    /// <param name="http">The mock transport.</param>
    /// <returns>The configured signing provider.</returns>
    private static ISigningProvider CreateProvider(string service, string path, string encoded, StubHttp http)
    {
        const int markerLength = 32;
        var marker = RandomNumberGenerator.GetHexString(markerLength);
        var settings = http.ToSettings();
        var time = TimeProvider.System;
        var origin = new Uri("https://relay.invalid");
        var reply = Reply.Json($$"""{"signature":"{{encoded}}"}""");
        switch (service)
        {
            case "signpath":
            {
                http.Add(Route.Post("/proxy/v1/org/SigningRequests"), Reply.Json($$"""{"Signature":"{{encoded}}"}"""));
                return new SignPathProvider(settings, new("org", "project", "policy", marker) { CertificateFile = path, Endpoint = new(origin, "/proxy") }, time);
            }

            case "digicert":
            {
                http.Add(Route.Get("/signingmanager/api/v1/keypairs/key"), Reply.Json("{}"));
                http.Add(Route.Post("/signingmanager/api/v1/keypairs/key/sign"), reply);
                return new DigiCertKeyLockerProvider(settings, new(marker) { CertificateFile = path, KeypairId = "key", Endpoint = origin }, time);
            }

            case "fortanix":
            {
                http.Add(Route.Post("/crypto/v1/sign"), reply);
                return new FortanixDsmProvider(settings, new("key", path) { AccessToken = marker, Endpoint = origin }, time);
            }

            case "venafi":
            {
                http.Add(Route.Post("/vedhsm/api/sign"), Reply.Json($$"""{"Success":true,"ResultData":"{{encoded}}"}"""));
                return new VenafiProvider(settings, new(origin, "label") { CertificateFile = path, KeyId = "key", AccessToken = marker }, time);
            }

            default:
                return CreateOtherProvider(service, path, encoded, http, marker, origin);
        }
    }

    /// <summary>Creates a signer whose service returns hexadecimal, signed-byte, or Base64 encoded bytes.</summary>
    /// <param name="service">The provider name.</param>
    /// <param name="path">The local certificate path.</param>
    /// <param name="encoded">The DER signature encoded as Base64.</param>
    /// <param name="http">The simulated signing service.</param>
    /// <param name="marker">The test credential.</param>
    /// <param name="origin">The local server origin.</param>
    /// <returns>The provider under test.</returns>
    private static ISigningProvider CreateOtherProvider(string service, string path, string encoded, StubHttp http, string marker, Uri origin)
    {
        var settings = http.ToSettings();
        var time = TimeProvider.System;
        switch (service)
        {
            case "garasign":
            {
                var bytes = string.Join(',', Convert.FromBase64String(encoded).Select(static value => unchecked((sbyte)value)));
                http.Add(Route.Post("/proxy/sign"), Reply.Json($$"""{"status":"SUCCESS","signature":[{{bytes}}]}"""));
                return new GaraSignProvider(settings, new("key") { CertificateFile = path, Endpoint = new(origin, "/proxy"), SessionToken = marker }, time);
            }

            case "codesignsecure":
            {
                var hex = Convert.ToHexString(Convert.FromBase64String(encoded));
                http.Add(Route.Post("/api/signing/sign/"), Reply.Json($$"""{"result":"{{hex}}"}"""));
                return new CodeSignSecureProvider(settings, new("key") { CertificateFile = path, Endpoint = origin, AccessToken = marker }, time);
            }

            case "signserver":
            {
                http.Add(Route.Post("/signserver/rest/v1/workers/worker/process"), Reply.Json($$"""{"data":"{{encoded}}"}"""));
                return new KeyfactorSignServerProvider(new(origin, "worker", path), new(settings, time));
            }

            default:
            {
                http.Add(Route.Post("/v1/transit/sign/key/sha2-256"), Reply.Json($$$"""{"data":{"signature":"{{{encoded}}}"}}"""));
                return new HashiCorpVaultProvider(new(origin, marker, "key", path), new(settings, time));
            }
        }
    }
}
