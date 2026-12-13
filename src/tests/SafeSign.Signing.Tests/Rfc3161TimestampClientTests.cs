// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Refit.Testing;
using SafeSign.Signing.Cms;

namespace SafeSign.Signing.Tests;

/// <summary>Verifies RFC 3161 timestamp requests and token validation using <see cref="StubHttp"/>.</summary>
public sealed class Rfc3161TimestampClientTests
{
    /// <summary>The TsaPath fixture value.</summary>
    private const string TsaPath = "/timestamp";

    /// <summary>The TsaOrigin fixture value.</summary>
    private const string TsaOrigin = "https://tsa.example.test";

    /// <summary>The TsaEndpoint fixture value.</summary>
    private const string TsaEndpoint = "https://tsa.example.test/timestamp";

    /// <summary>The RSA key size for the synthetic timestamp authority.</summary>
    private const int TsaKeySize = 2048;

    /// <summary>The timestamping extended key usage OID.</summary>
    private const string TimeStampingEkuOid = "1.3.6.1.5.5.7.3.8";

    /// <summary>The id-ct-TSTInfo OID.</summary>
    private const string TstInfoOid = "1.2.840.113549.1.9.16.1.4";

    /// <summary>The TSA policy OID used in synthetic responses.</summary>
    private const string TsaPolicyOid = "1.3.6.1.4.1.99999.1";

    /// <summary>The synthetic digest length in bytes.</summary>
    private const int SampleInputLength = 64;

    /// <summary>Sends an RFC 3161 timestamp request to a <see cref="StubHttp"/> TSA responder and verifies the returned signed token.</summary>
    /// <returns>A task representing the asynchronous test operation.</returns>
    [Test]
    public Task RequestAsync_ValidatesAndExtractsSignedTimestampToken() =>
        VerifyRequestAsyncValidatesAndExtractsSignedTimestampTokenAsync(RandomNumberGenerator.GetBytes(SampleInputLength));

    /// <summary>Checks timestamp placement in detached and encapsulated CMS signatures.</summary>
    /// <param name="placement">The timestamp attribute requested by the format.</param>
    /// <param name="detached">Whether the verifier supplies the original content.</param>
    /// <returns>The CMS and timestamp signature checks.</returns>
    [Test]
    [Arguments(CmsTimestampPlacement.Cms, true)]
    [Arguments(CmsTimestampPlacement.Authenticode, false)]
    [Arguments(CmsTimestampPlacement.None, false)]
    public Task TimestampVouchesForSigner(CmsTimestampPlacement placement, bool detached) =>
        VerifyEmbeddedTimestampAsync("CMS payload"u8.ToArray(), placement, detached);

    /// <summary>Checks that a non-timestamp content type cannot leak the request URL through a diagnostic.</summary>
    /// <returns>The response validation checks.</returns>
    [Test]
    public Task RequestRejectsIncorrectMediaType() => VerifyIncorrectMediaTypeAsync("application/json", []);

    /// <summary>Checks that a timestamp with the correct imprint but an invalid CMS signature is rejected.</summary>
    /// <returns>The signature checks.</returns>
    [Test]
    public async Task RequestRejectsUnverifiedSignature()
    {
        using var certificate = CreateTsaCertificate();
        using var http = new StubHttp
        {
            {
                Route.Post(TsaPath),
                Reply.From(async (request, token) =>
                {
                    var reply = BuildTimeStampResp(await request.Content!.ReadAsByteArrayAsync(token), certificate);
                    reply[^1] ^= 1;
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(reply) };
                })
            },
        };
        var api = http.CreateGeneratedClient<IRfc3161TimestampApi>(TsaOrigin);
        var settings = new TimestampSettings(new(TsaEndpoint), HashAlgorithmName.SHA256, api);
        var failure = await Assert.ThrowsAsync<CryptographicException>(async () => _ = await Rfc3161TimestampClient.RequestAsync(settings, default, CancellationToken.None));
        await Assert.That(failure!.Message).DoesNotContain("tsa.example.test");
    }

    /// <summary>Sends an RFC 3161 timestamp request to a <see cref="StubHttp"/> TSA responder and verifies the returned signed token.</summary>
    /// <param name="payload">The input bytes for this signing case.</param>
    /// <returns>The asynchronous verification.</returns>
    internal static async Task VerifyRequestAsyncValidatesAndExtractsSignedTimestampTokenAsync(byte[] payload)
    {
        using var tsaCert = CreateTsaCertificate();
        using var http = CreateResponder(tsaCert, includeContentType: true);

        var api = http.CreateGeneratedClient<IRfc3161TimestampApi>(TsaOrigin);

        var settings = new TimestampSettings(new Uri(TsaEndpoint), HashAlgorithmName.SHA256, api);
        var tokenBytes = await Rfc3161TimestampClient.RequestAsync(settings, payload, CancellationToken.None);

        await http.VerifyAllCalledAsync();
        await Assert.That(http.Requests[0].Content?.Headers.ContentType?.MediaType).IsEqualTo("application/timestamp-query");
        await Assert.That(Rfc3161TimestampToken.TryDecode(tokenBytes, out var token, out _)).IsTrue();
        await Assert.That(token).IsNotNull();
        var differentHash = SHA256.HashData(payload);
        differentHash[0] ^= 1;
        var failure = Assert.Throws<CryptographicException>(() => _ = Rfc3161TimestampClient.EncodeVerifiedToken(token!, differentHash, HashAlgorithmName.SHA256));
        await Assert.That(failure!.Message).Contains("does not verify");
    }

    /// <summary>Checks that an unrelated HTTP representation is not decoded as a timestamp.</summary>
    /// <param name="mediaType">The incorrect content type.</param>
    /// <param name="payload">The data to timestamp.</param>
    /// <returns>The diagnostic checks.</returns>
    internal static async Task VerifyIncorrectMediaTypeAsync(string mediaType, byte[] payload)
    {
        using var http = new StubHttp
        {
            { Route.Post(TsaPath), Reply.From((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}", System.Text.Encoding.UTF8, mediaType) })) },
        };
        var api = http.CreateGeneratedClient<IRfc3161TimestampApi>(TsaOrigin);
        var settings = new TimestampSettings(new(TsaEndpoint), HashAlgorithmName.SHA256, api);
        var failure = await Assert.ThrowsAsync<CryptographicException>(async () => _ = await Rfc3161TimestampClient.RequestAsync(settings, payload, CancellationToken.None));
        await Assert.That(failure!.Message).Contains("application/timestamp-reply");
        await Assert.That(failure.Message).DoesNotContain("tsa.example.test");
    }

    /// <summary>Checks both CMS signatures and the binding between the timestamp and the actual signature bytes.</summary>
    /// <param name="payload">The signed bytes.</param>
    /// <param name="placement">The requested attribute type.</param>
    /// <param name="detached">Whether the original bytes accompany the signature.</param>
    /// <returns>The signature checks.</returns>
    internal static async Task VerifyEmbeddedTimestampAsync(byte[] payload, CmsTimestampPlacement placement, bool detached)
    {
        using var provider = new TestEcdsaSigningProvider();
        using var tsa = CreateTsaCertificate();
        using var http = CreateResponder(tsa, includeContentType: false);
        var settings = new TimestampSettings(new(TsaEndpoint), HashAlgorithmName.SHA256, http.CreateGeneratedClient<IRfc3161TimestampApi>(TsaOrigin));
        var session = new SigningSession(provider, new(provider.Certificate, [tsa]), HashAlgorithmName.SHA256, settings, null, null, TimeProvider.System);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteOctetString(payload);
        var input = new CmsSignedContent(CmsOids.Data, detached ? ReadOnlyMemory<byte>.Empty : writer.Encode(), payload, [], placement);
        var encoded = await CmsSignedDataBuilder.CreateAsync(session, input, CancellationToken.None);
        var cms = detached ? new SignedCms(new ContentInfo(payload), detached: true) : new SignedCms();
        cms.Decode(encoded);
        cms.CheckSignature(verifySignatureOnly: true);
        await Assert.That(cms.Certificates.Contains(tsa)).IsTrue();
        var signer = cms.SignerInfos[0];
        if (placement == CmsTimestampPlacement.None)
        {
            await Assert.That(http.Requests).IsEmpty();
            await Assert.That(signer.UnsignedAttributes.Count).IsZero();
            return;
        }

        await http.VerifyAllCalledAsync();
        var attribute = signer.UnsignedAttributes[0];
        var expectedOid = placement == CmsTimestampPlacement.Cms ? "1.2.840.113549.1.9.16.2.14" : "1.3.6.1.4.1.311.3.3.1";
        await Assert.That(attribute.Oid!.Value).IsEqualTo(expectedOid);
        var raw = attribute.Values[0].RawData;
        await Assert.That(Rfc3161TimestampToken.TryDecode(raw, out var token, out var consumed)).IsTrue();
        await Assert.That(consumed).IsEqualTo(raw.Length);
        await Assert.That(token!.VerifySignatureForData(signer.GetSignature(), out var authority)).IsTrue();
        using (authority)
        {
            await Assert.That(authority!.Thumbprint).IsEqualTo(tsa.Thumbprint);
        }
    }

    /// <summary>Creates a local timestamp responder that signs the imprint and nonce from the request.</summary>
    /// <param name="tsa">The signing authority.</param>
    /// <param name="includeContentType">Whether the reply includes its optional HTTP media type.</param>
    /// <returns>The simulated HTTP transport.</returns>
    private static StubHttp CreateResponder(X509Certificate2 tsa, bool includeContentType) => new()
    {
        {
            Route.Post(TsaPath),
            Reply.From(async (request, ct) =>
            {
                var bytes = await request.Content!.ReadAsByteArrayAsync(ct);
                var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(BuildTimeStampResp(bytes, tsa)) };
                if (includeContentType)
                {
                    response.Content.Headers.ContentType = new("application/timestamp-reply");
                }

                return response;
            })
        },
    };

    /// <summary>Creates a self-signed certificate with the critical id-kp-timeStamping EKU required by RFC 3161.</summary>
    /// <returns>The TSA certificate with private key.</returns>
    private static X509Certificate2 CreateTsaCertificate()
    {
        var now = TimeProvider.System.GetUtcNow();
        using var rsa = RSA.Create(TsaKeySize);
        var req = new CertificateRequest("CN=SafeSign Test TSA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new(TimeStampingEkuOid)], critical: true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        return req.CreateSelfSigned(now.AddDays(-1), now.AddYears(1));
    }

    /// <summary>Builds a DER-encoded RFC 3161 TimeStampResp for the given request bytes.</summary>
    /// <param name="requestBytes">The DER-encoded TimeStampReq.</param>
    /// <param name="tsaCert">The TSA signing certificate.</param>
    /// <returns>The DER-encoded TimeStampResp.</returns>
    /// <exception cref="InvalidOperationException">The request bytes could not be decoded.</exception>
    private static byte[] BuildTimeStampResp(byte[] requestBytes, X509Certificate2 tsaCert)
    {
        if (!Rfc3161TimestampRequest.TryDecode(requestBytes, out var request, out _))
        {
            throw new InvalidOperationException("Failed to decode RFC 3161 request.");
        }

        var tstWriter = new AsnWriter(AsnEncodingRules.DER);
        using (tstWriter.PushSequence())
        {
            tstWriter.WriteInteger(1);
            tstWriter.WriteObjectIdentifier(TsaPolicyOid);
            using (tstWriter.PushSequence())
            {
                using (tstWriter.PushSequence())
                {
                    tstWriter.WriteObjectIdentifier(request.HashAlgorithmId.Value!);
                    tstWriter.WriteNull();
                }

                tstWriter.WriteOctetString(request.GetMessageHash().Span);
            }

            tstWriter.WriteInteger(1);
            tstWriter.WriteGeneralizedTime(TimeProvider.System.GetUtcNow(), omitFractionalSeconds: true);
            if (request.GetNonce() is { } nonce)
            {
                tstWriter.WriteInteger(nonce.Span);
            }
        }

        var contentInfo = new ContentInfo(new Oid(TstInfoOid), tstWriter.Encode());
        var signedCms = new SignedCms(contentInfo, detached: false);
        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, tsaCert) { DigestAlgorithm = new(CmsOids.Sha256), IncludeOption = X509IncludeOption.EndCertOnly };
        _ = signer.SignedAttributes.Add(new AsnEncodedData(new Oid(CmsOids.SigningCertificateV2), CmsAttributes.EncodeSigningCertificateV2Value(tsaCert)));
        signedCms.ComputeSignature(signer);
        var tokenDer = signedCms.Encode();

        var respWriter = new AsnWriter(AsnEncodingRules.DER);
        using (respWriter.PushSequence())
        {
            using (respWriter.PushSequence())
            {
                respWriter.WriteInteger(0);
            }

            respWriter.WriteEncodedValue(tokenDer);
        }

        return respWriter.Encode();
    }
}
