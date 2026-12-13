// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using Refit.Testing;
using SafeSign.Providers.Aws;
using SafeSign.Providers.Azure;
using SafeSign.Providers.AzureArtifactSigning;
using SafeSign.Providers.DigiCert;
using SafeSign.Providers.EncryptionConsulting;
using SafeSign.Providers.GaraSign;
using SafeSign.Providers.Google;
using SafeSign.Providers.Shared;
using SafeSign.Providers.SignPath;
using SafeSign.Providers.SignServer;
using SafeSign.Providers.Vault;
using SafeSign.Providers.Venafi;
using SafeSign.Signing;

namespace SafeSign.Providers.Tests;

/// <summary>Checks signing service response contracts using the real request and deserialization paths.</summary>
public sealed class ProviderReplyTests
{
    /// <summary>The test server's origin.</summary>
    private const string Origin = "https://sign.invalid";

    /// <summary>The size of an ephemeral test credential.</summary>
    private const int MarkerLength = 32;

    /// <summary>The common diagnostic when the service returns no signature.</summary>
    private const string NoSignature = "no signature";

    /// <summary>Checks that a failed or incomplete Azure operation cannot produce a signature.</summary>
    /// <param name="status">The service status.</param>
    /// <param name="operation">An operation id, or an empty string to omit it.</param>
    /// <param name="expected">The actionable part of the diagnostic.</param>
    /// <returns>The error checks.</returns>
    [Test]
    [Arguments("Failed", "id", "Failed")]
    [Arguments("Canceled", "id", "Canceled")]
    [Arguments("Cancelled", "id", "Cancelled")]
    [Arguments("TimedOut", "id", "TimedOut")]
    [Arguments("Running", "", "without an operationId")]
    [Arguments("Running", "id", "timed out")]
    [Arguments("Succeeded", "id", "without returning a signature")]
    public Task AzureArtifactStopsWithoutPolling(string status, string operation, string expected) =>
        VerifyArtifactStatusAsync(status, operation, expected, "abc"u8.ToArray());

    /// <summary>Checks certificate lookups with missing, unrelated or incomplete service records.</summary>
    /// <param name="name">The provider under test.</param>
    /// <param name="body">The service's lookup result.</param>
    /// <param name="expected">The diagnostic distinguishing the failure.</param>
    /// <returns>The lookup checks.</returns>
    [Test]
    [Arguments("azure", "{}", "no certificate data")]
    [Arguments("azure", """{"cer":"AQ=="}""", "key identifier")]
    [Arguments("signpath", "{}", "no certificate")]
    [Arguments("signpath", """{"signingPolicies":[{"projectSlug":"other"},{"projectSlug":"project","signingPolicySlug":"other"}]}""", "no certificate")]
    [Arguments("signpath", """{"signingPolicies":[{"projectSlug":"project","signingPolicySlug":"policy"}]}""", "no certificate")]
    [Arguments("garasign", """{"status":"SUCCESS","keys":[{"name":"other"}]}""", "does not contain key")]
    [Arguments("garasign", """{"status":"SUCCESS","keys":[{"name":"key","certChain":[]}]}""", "empty certificate chain")]
    [Arguments("digicert", """{"items":[]}""", "no matching active certificate")]
    [Arguments("codesignsecure", "{}", "no certificate")]
    [Arguments("codesignsecure", """{"message":""}""", "no certificate")]
    [Arguments("venafi", """{"Success":false}""", "no certificates")]
    [Arguments("venafi", """{"Success":true,"Certificates":[]}""", "no certificates")]
    [Arguments("venafi", """{"Success":true,"Certificates":[{}]}""", "no KeyId")]
    [Arguments("venafi", """{"Success":true,"Certificates":[{"KeyId":"id"}]}""", "empty certificate data")]
    public Task CertificateLookupReportsUnusableRecord(string name, string body, string expected) =>
        VerifyLookupAsync(name, body, expected, RandomNumberGenerator.GetHexString(MarkerLength));

    /// <summary>Checks direct API clients with empty signature replies rather than an HTTP error.</summary>
    /// <returns>The signing checks.</returns>
    [Test]
    public Task MissingSignatureIsNotAnEmptySuccess() => VerifyMissingSignatureAsync("abc"u8.ToArray());

    /// <summary>Checks the response to a signing operation for a particular digest and operation identifier.</summary>
    /// <param name="status">The reported state.</param>
    /// <param name="operation">The returned operation identifier.</param>
    /// <param name="expected">The expected diagnostic.</param>
    /// <param name="payload">The data to sign.</param>
    /// <returns>The status checks.</returns>
    internal static async Task VerifyArtifactStatusAsync(string status, string operation, string expected, byte[] payload)
    {
        var body = $$"""{"status":"{{status}}","operationId":"{{operation}}"}""";
        using var http = new StubHttp { { Route.Post("/codesigningaccounts/acct/certificateprofiles/profile/sign"), Reply.Json(body) } };
        var options = new AzureArtifactSigningOptions(new(Origin), "acct", "profile") { PollTimeout = TimeSpan.Zero };
        var request = new SignDigestRequest(SHA256.HashData(payload), HashAlgorithmName.SHA256);
        var error = await Assert.ThrowsAsync<ProviderRequestException>(async () =>
            _ = await AzureArtifactSigningRequests.SignAsync(http.ToSettings(), options, PublicKeyKind.Rsa, request, RandomNumberGenerator.GetHexString(MarkerLength), CancellationToken.None));
        await Assert.That(error!.Message).Contains(expected);
        await http.VerifyAllCalledAsync();
    }

    /// <summary>Reads the supplied service record through its real client and verifies a safe diagnostic.</summary>
    /// <param name="name">The provider name.</param>
    /// <param name="body">The returned JSON.</param>
    /// <param name="expected">The user-facing guidance.</param>
    /// <param name="secret">The private token.</param>
    /// <returns>The certificate checks.</returns>
    internal static async Task VerifyLookupAsync(string name, string body, string expected, string secret)
    {
        using var http = new StubHttp();
        Uri origin = new(Origin);
        var settings = http.ToSettings();
        var time = TimeProvider.System;
        ISigningProvider provider;
        switch (name)
        {
            case "azure":
            {
                http.Add(Route.Get("/certificates/signer"), Reply.Json(body));
                provider = new AzureKeyVaultProvider(settings, new(origin, "signer") { AccessToken = secret }, time);
                break;
            }

            case "signpath":
            {
                http.Add(Route.Get("/v1/org/Cryptoki/MySigningPolicies"), Reply.Json(body));
                provider = new SignPathProvider(settings, new("org", "project", "policy", secret) { Endpoint = origin }, time);
                break;
            }

            case "garasign":
            {
                http.Add(Route.Post("/keystore"), Reply.Json(body));
                provider = new GaraSignProvider(settings, new("key") { Endpoint = origin, SessionToken = secret }, time);
                break;
            }

            case "digicert":
            {
                http.Add(Route.Get("/signingmanager/api/v1/certificates"), Reply.Json(body));
                provider = new DigiCertKeyLockerProvider(settings, new(secret) { Endpoint = origin, CertificateAlias = "key" }, time);
                break;
            }

            case "codesignsecure":
            {
                http.Add(Route.Get("/api/certificate_manage/activecerts/"), Reply.Json(body));
                provider = new CodeSignSecureProvider(settings, new("cert") { Endpoint = origin, AccessToken = secret }, time);
                break;
            }

            default:
            {
                http.Add(Route.Post("/vedhsm/api/getobjects"), Reply.Json(body));
                provider = new VenafiProvider(settings, new(origin, "key") { AccessToken = secret }, time);
                break;
            }
        }

        var error = await Assert.ThrowsAsync<ProviderRequestException>(async () => _ = await provider.GetCertificateAsync(CancellationToken.None));
        await Assert.That(error!.Message).Contains(expected);
        await Assert.That(error.Message).DoesNotContain(secret);
        await http.VerifyAllCalledAsync();
    }

    /// <summary>Checks the response to a signing request that returns no signature for the digest.</summary>
    /// <param name="payload">The data to sign.</param>
    /// <returns>The signature checks.</returns>
    internal static async Task VerifyMissingSignatureAsync(byte[] payload)
    {
        const string certificatePath = "unused.pem";
        var token = CancellationToken.None;
        var secret = RandomNumberGenerator.GetHexString(MarkerLength);
        var request = new SignDigestRequest(SHA512.HashData(payload), HashAlgorithmName.SHA512);
        using var http = new StubHttp
        {
            { Route.Post("/"), Reply.Json("{}") },
            { Route.Post("/keys/key/ver/sign"), Reply.Json("{}") },
            { Route.Post("/v1/key:asymmetricSign"), Reply.Json("{}") },
            { Route.Post("/v1/transit/sign/key/sha2-512"), Reply.Json("{}") },
            { Route.Post("/signserver/rest/v1/workers/worker/process"), Reply.Json("{}") },
        };
        var settings = http.ToSettings();
        var origin = new Uri(Origin);
        var time = TimeProvider.System;
        var retry = ProviderRetryOptions.FastTest;
        var credentials = new AwsCredentials("account", secret, null);
        var options = new AwsKmsOptions("key", "us-east-1", credentials, certificatePath);
        var missingAws = await Assert.ThrowsAsync<ProviderRequestException>(async () =>
            _ = await AwsKmsRequests.SignAsync(settings, options, PublicKeyKind.Rsa, request, time.GetUtcNow(), token));
        await Assert.That(missingAws!.Message).Contains(NoSignature);
        var text = Convert.ToHexString(payload);
        var canonical = new AwsSigV4Input("GET", new($"https://sign.invalid/path?z={text}&a=1"), [], text, options.Region, "kms", credentials, DateTimeOffset.UnixEpoch);
        await Assert.That(AwsSigV4.CanonicalRequest(canonical)).IsEqualTo($"GET\n/path\na=1&z={text}\n\n\n{text}");
        var keyVault = await Assert.ThrowsAsync<ProviderRequestException>(async () =>
            _ = await AzureKeyVaultRequests.SignAsync(settings, $"{Origin}/keys/key/ver", PublicKeyKind.Ecdsa, request, secret, token));
        var google = await Assert.ThrowsAsync<ProviderRequestException>(async () =>
            _ = await GoogleKmsRequests.SignAsync(settings, new("key", certificatePath) { Endpoint = origin }, request.Digest, request.HashAlgorithm, secret, token));
        var vault = await Assert.ThrowsAsync<ProviderRequestException>(async () =>
            _ = await VaultRequests.SignAsync(VaultRequests.CreateApi(settings, origin), new(origin, secret, "key", certificatePath), PublicKeyKind.Ecdsa, request, time, retry, token));
        var server = await Assert.ThrowsAsync<ProviderRequestException>(async () =>
            _ = await SignServerRequests.SignAsync(SignServerRequests.CreateApi(settings, origin), new(origin, "worker", certificatePath), request, time, retry, token));
        await Assert.That(keyVault!.Message).Contains(NoSignature);
        await Assert.That(google!.Message).Contains(NoSignature);
        await Assert.That(vault!.Message).Contains("did not include a signature");
        await Assert.That(server!.Message).Contains("did not include signature data");
        await http.VerifyAllCalledAsync();
    }
}
