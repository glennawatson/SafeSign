// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Refit.Testing;
using SafeSign.Providers.Azure;
using SafeSign.Providers.AzureArtifactSigning;
using SafeSign.Providers.Google;
using SafeSign.Providers.Shared;
using SafeSign.Signing;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Providers.Tests;

/// <summary>Verifies that Azure and Google return an ECDSA wire signature usable by CMS verifiers.</summary>
public sealed class CloudSignatureEncodingTests
{
    /// <summary>Checks all three services against the same independent P-256 verifier.</summary>
    /// <returns>The signature checks.</returns>
    [Test]
    public Task EcSignaturesMatchTheCertificate() => VerifyAsync("message"u8.ToArray());

    /// <summary>Signs a digest locally, delivers it in each service's encoding and verifies its returned DER.</summary>
    /// <param name="message">The data to sign.</param>
    /// <returns>The service checks.</returns>
    internal static async Task VerifyAsync(byte[] message)
    {
        var token = CancellationToken.None;
        using var signer = EphemeralSigningKeys.CreateP256();
        var digest = SHA256.HashData(message);
        var raw = signer.SignHash(digest, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var der = signer.SignHash(digest, DSASignatureFormat.Rfc3279DerSequence);
        var id = Convert.ToHexString(digest);
        var certRequest = new CertificateRequest("CN=Cloud Key", signer, HashAlgorithmName.SHA256);
        var now = TimeProvider.System.GetUtcNow();
        using var cert = certRequest.CreateSelfSigned(now, now.AddDays(1));
        var directory = Directory.CreateTempSubdirectory();
        var path = Path.Combine(directory.FullName, "public.pem");
        try
        {
            await File.WriteAllTextAsync(path, cert.ExportCertificatePem(), token);
            using var http = new StubHttp();
            var origin = new Uri("https://cloud.invalid");
            var keyUri = new Uri(origin, "/keys/key/v1");
            var bundle = Reply.Json($$"""{"kid":"{{keyUri}}","cer":"{{Convert.ToBase64String(cert.RawData)}}"}""");
            http.Add(Route.Get("/certificates/key/v1"), bundle);
            http.Add(Route.Get("/certificates/key/v1"), bundle);
            http.Add(Route.Post("/keys/key/v1/sign"), Reply.Json($$"""{"value":"{{Base64Url.EncodeToString(raw)}}"}"""));
            http.Add(Route.Post("/codesigningaccounts/account/certificateprofiles/profile/sign"), Reply.Json($$"""{"status":"Succeeded","signature":"{{Convert.ToBase64String(raw)}}"}"""));
            http.Add(Route.Post("/v1/key:asymmetricSign"), Reply.Json($$"""{"signature":"{{Convert.ToBase64String(der)}}"}"""));
            var settings = http.ToSettings();
            var options = new AzureKeyVaultOptions(origin, "key") { CertificateVersion = "v1", ChainPath = path, AccessToken = id };
            var loaded = await AzureKeyVaultRequests.GetCertificateAsync(settings, options, id, token);
            await Assert.That(loaded.Cer.Span.SequenceEqual(cert.RawDataMemory.Span)).IsTrue();
            var azure = new AzureKeyVaultProvider(settings, options, TimeProvider.System);
            var request = new SignDigestRequest(digest, HashAlgorithmName.SHA256);
            var artifact = await AzureArtifactSigningRequests.SignAsync(settings, new(origin, "account", "profile"), PublicKeyKind.Ecdsa, request, id, token);
            var google = new GoogleCloudKmsProvider(settings, new("key", path) { AccessToken = id, Endpoint = origin }, TimeProvider.System);
            foreach (var signature in new[] { artifact, await azure.SignDigestAsync(request, token), await google.SignDigestAsync(request, token) })
            {
                await Assert.That(signer.VerifyHash(digest, signature, DSASignatureFormat.Rfc3279DerSequence)).IsTrue();
            }

            await http.VerifyAllCalledAsync();
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}
