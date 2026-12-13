// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Net;
using System.Security.Cryptography.X509Certificates;
using CsCheck;
using Refit.Testing;
using SafeSign.Providers.Shared;

namespace SafeSign.Providers.Tests.Fuzzing;

/// <summary>Checks remote response handling against HTTP semantics without contacting a signing service.</summary>
public sealed class ProviderDiagnosticsFuzzTests
{
    /// <summary>Largest generated HTTP body for each status check.</summary>
    private const int MaxBodyBytes = 257;

    /// <summary>Lowest standard HTTP status code.</summary>
    private const int FirstStatus = 100;

    /// <summary>Highest server error status.</summary>
    private const int LastStatus = 599;

    /// <summary>Checks record selection and signing with unique generated keypair identifiers.</summary>
    /// <returns>The KeyLocker checks.</returns>
    [Test]
    public Task KeypairSelectionPreservesIdentity() =>
        Gen.Byte.Array[1, 16].SampleAsync(static bytes => KeyLockerLookupTests.VerifySelectionAsync(Convert.ToHexString(bytes)), iter: 8);

    /// <summary>Checks redirect fallbacks and task polling for generated authorization codes and delay hints.</summary>
    /// <returns>The metadata checks.</returns>
    [Test]
    public Task CertumDoesNotRequireOptionalTransportFields() =>
        Gen.Select(Gen.Byte.Array[1, 32], Gen.Int[-500, 3000]).SampleAsync(static (bytes, delay) => CertumProtocolTests.VerifyMetadataAsync(Convert.ToHexString(bytes), delay), iter: 16);

    /// <summary>Checks response disposal, retry ceilings and retry classification with generated reply data.</summary>
    /// <returns>The transport checks.</returns>
    [Test]
    public Task RetryDecisionsPreserveResponseOwnership() =>
        Gen.Select(Gen.Bool, Gen.Byte.Array[0, MaxBodyBytes], Gen.Int[1, 3600], Gen.OneOf(HttpStatusCode.TooManyRequests, HttpStatusCode.ServiceUnavailable)).SampleAsync(
            static async (limit, body, seconds, status) =>
            {
                await ProviderFailureTests.VerifyUnreadableReplyAsync(limit, body);
                await ProviderFailureTests.VerifyServerWaitAsync(TimeSpan.FromSeconds(seconds), status);
                await ProviderFailureTests.VerifyTransportRetryAsync(limit, Convert.ToHexString(body));
            },
            iter: 32);

    /// <summary>Checks that no generated digest can succeed without both an authorization and signature.</summary>
    /// <returns>The CSC reply checks.</returns>
    [Test]
    public Task CscRequiresBothAuthorizationAndSignature() =>
        Gen.Byte.Array[0, MaxBodyBytes].SampleAsync(static bytes => CscResponseTests.VerifyRepliesAsync($"private-{Convert.ToHexString(bytes)}", bytes), iter: 8);

    /// <summary>Checks failed Azure signing jobs, including missing handles and absent successful signatures.</summary>
    /// <param name="state">The server state.</param>
    /// <param name="missingId">Whether to omit the operation handle.</param>
    /// <param name="hint">The required diagnostic.</param>
    /// <returns>The generated job checks.</returns>
    [Test]
    [Arguments("Failed", false, "Failed")]
    [Arguments("Canceled", false, "Canceled")]
    [Arguments("Cancelled", false, "Cancelled")]
    [Arguments("TimedOut", false, "TimedOut")]
    [Arguments("Running", true, "without an operationId")]
    [Arguments("Running", false, "timed out")]
    [Arguments("Succeeded", false, "without returning a signature")]
    public Task FailedJobDoesNotReturnASignature(string state, bool missingId, string hint) =>
        Gen.Byte.Array[1, MaxBodyBytes].SampleAsync(
            bytes => ProviderReplyTests.VerifyArtifactStatusAsync(state, missingId ? string.Empty : Convert.ToHexString(bytes), hint, bytes),
            iter: 8);

    /// <summary>Checks responses with no usable certificate, including unrelated provider records.</summary>
    /// <returns>The generated lookup checks.</returns>
    [Test]
    public Task UnrelatedRecordsCannotSelectACertificate() =>
        Gen.Byte.Array[1, 32].SampleAsync(
            static async bytes =>
            {
                var token = $"private-{Convert.ToHexString(bytes)}";
                const string noCertificate = "no certificate";
                const string venafi = "venafi";
                var policies = $$"""{"signingPolicies":[{"projectSlug":"{{token}}"},{"projectSlug":"project","signingPolicySlug":"{{token}}"}]}""";
                await ProviderReplyTests.VerifyLookupAsync("azure", $$"""{"unused":"{{token}}"}""", "no certificate data", token);
                await ProviderFailureTests.VerifyEmptyChainAsync(Convert.ToHexString(bytes), token);
                await ProviderReplyTests.VerifyLookupAsync("azure", $$"""{"cer":"{{Convert.ToBase64String(bytes)}}"}""", "key identifier", token);
                await ProviderReplyTests.VerifyLookupAsync("signpath", policies, noCertificate, token);
                await ProviderReplyTests.VerifyLookupAsync("signpath", "{}", noCertificate, token);
                await ProviderReplyTests.VerifyLookupAsync("codesignsecure", "{}", noCertificate, token);
                await ProviderReplyTests.VerifyLookupAsync("codesignsecure", """{"message":""}""", noCertificate, token);
                const string gara = "garasign";
                const string keystore = "could not open the keystore";
                await ProviderReplyTests.VerifyLookupAsync(gara, """{"status":"SUCCESS","keys":[{"name":"key","certChain":[]}]}""", "empty certificate chain", token);
                await ProviderReplyTests.VerifyLookupAsync(gara, $$"""{"status":"{{token}}"}""", keystore, token);
                await ProviderReplyTests.VerifyLookupAsync(gara, """{"status":"SUCCESS"}""", keystore, token);
                await ProviderReplyTests.VerifyLookupAsync(gara, """{"status":"SUCCESS","keys":[{"name":"key"}]}""", "empty certificate chain", token);
                await ProviderReplyTests.VerifyLookupAsync(gara, $$"""{"status":"SUCCESS","keys":[{"name":"{{token}}"}]}""", "does not contain key", token);
                await ProviderReplyTests.VerifyLookupAsync("digicert", $$"""{"items":[],"next":"{{token}}"}""", "no matching active certificate", token);
                await ProviderReplyTests.VerifyLookupAsync(venafi, """{"Success":false}""", "no certificates", token);
                await ProviderReplyTests.VerifyLookupAsync(venafi, """{"Success":true,"Certificates":[]}""", "no certificates", token);
                await ProviderReplyTests.VerifyLookupAsync(venafi, """{"Success":true,"Certificates":[{}]}""", "no KeyId", token);
                await ProviderReplyTests.VerifyLookupAsync(venafi, $$"""{"Success":true,"Certificates":[{"KeyId":"{{token}}"}]}""", "empty certificate data", token);
            },
            iter: 8);

    /// <summary>Checks that omitting the signature is an error for any message digest.</summary>
    /// <returns>The signing checks.</returns>
    [Test]
    public Task ProviderMustReturnSignatureBytes() =>
        Gen.Byte.Array[0, MaxBodyBytes].SampleAsync(ProviderReplyTests.VerifyMissingSignatureAsync, iter: 8);

    /// <summary>Checks that bad signature data cannot be accepted for any submitted digest.</summary>
    /// <param name="prefix">The invalid response prefix.</param>
    /// <param name="message">The expected failure.</param>
    /// <returns>The signing checks.</returns>
    [Test]
    [Arguments("{!", "malformed JSON")]
    [Arguments("!", "a non-hexadecimal signature")]
    public Task InvalidSignatureNeverReturnsBytes(string prefix, string message) =>
        Gen.Byte.Array[0, MaxBodyBytes].SampleAsync(
            bytes => EnterpriseProviderTests.VerifyInvalidSecureReplyAsync($"{prefix}{Convert.ToHexString(bytes)}", $"CodeSign Secure returned {message}.", bytes),
            iter: 4);

    /// <summary>Checks that no failure stage reveals generated service details.</summary>
    /// <returns>The HTTP failure checks.</returns>
    [Test]
    public Task TypedResponsesKeepRemoteDetailsPrivate() =>
        Gen.Byte.Array[1, MaxBodyBytes].SampleAsync(static bytes => HttpResponseContractTests.VerifyResponsesAsync($"private-{Convert.ToHexString(bytes)}"), iter: 16);

    /// <summary>Checks status and cause preservation over generated HTTP statuses and messages.</summary>
    /// <returns>The diagnostic checks.</returns>
    [Test]
    public Task ExceptionsKeepCauseAndStatus() =>
        Gen.Select(Gen.Int[FirstStatus, LastStatus], Gen.Byte.Array[0, MaxBodyBytes]).SampleAsync(static (code, bytes) =>
            HttpResponseContractTests.VerifyExceptionsAsync(Convert.ToHexString(bytes), (HttpStatusCode)code));

    /// <summary>Checks that only non-macOS imports request ephemeral storage.</summary>
    /// <returns>The flag checks.</returns>
    [Test]
    public Task CertificateStorageMatchesThePlatform() =>
        Gen.Bool.SampleAsync(static async mac =>
        {
            var flags = ProviderHttp.GetKeyStorageFlags(mac);
            await Assert.That((flags & X509KeyStorageFlags.EphemeralKeySet) != 0).IsEqualTo(!mac);
            await Assert.That(flags & X509KeyStorageFlags.Exportable).IsEqualTo(X509KeyStorageFlags.Exportable);
        });

    /// <summary>Checks raw and typed failure handling over generated status codes and response bodies.</summary>
    /// <returns>The generated checks.</returns>
    [Test]
    public Task RawReplyPreservesOnlySuccessBodies() =>
        Gen.Select(Gen.Int[FirstStatus, LastStatus], Gen.Byte.Array[0, MaxBodyBytes]).SampleAsync(static async (code, bytes) =>
        {
            using var response = new HttpResponseMessage((HttpStatusCode)code) { Content = new ByteArrayContent(bytes), ReasonPhrase = "private reason" };
            if (response.IsSuccessStatusCode)
            {
                var actual = await ProviderHttp.ReadBytesAsync(response, "Sign", CancellationToken.None);
                await Assert.That(actual.AsSpan().SequenceEqual(bytes)).IsTrue();
                return;
            }

            var error = await Assert.ThrowsAsync<ProviderRequestException>(async () => _ = await ProviderHttp.ReadBytesAsync(response, "Sign", CancellationToken.None));
            await Assert.That(error!.StatusCode).IsEqualTo((HttpStatusCode)code);
            await Assert.That(error.Message).StartsWith($"Sign (HTTP {code}): ");
            await Assert.That(error.Message).DoesNotContain("private reason");
        });

    /// <summary>Checks that generated malformed token replies never disclose their contents.</summary>
    /// <returns>The generated checks.</returns>
    [Test]
    public Task OAuthFailureNeverExposesTheBody() =>
        Gen.Select(Gen.Bool, Gen.Byte.Array[1, MaxBodyBytes]).SampleAsync(static async (validJson, bytes) =>
        {
            var marker = $"private-{Convert.ToHexString(bytes)}";
            var body = validJson ? $$"""{"error_description":"{{marker}}"}""" : marker;
            using var http = new StubHttp { { Route.Post("/token"), Reply.Json(body) } };
            var error = await Assert.ThrowsAsync<ProviderRequestException>(
                async () => _ = await OAuthTokenClient.RequestAsync(http.ToSettings(), new("https://test.invalid/token"), [], TimeProvider.System, CancellationToken.None));
            await Assert.That(error!.Message).Contains(validJson ? "no access_token" : "could not be read");
            await Assert.That(error.Message).DoesNotContain(marker);
        });
}
