// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using SafeSign.Signing.Cms;

namespace SafeSign.Formats.Tests;

/// <summary>Creates independently signed RFC 3161 responses without network access.</summary>
internal sealed class VsixTestTimestampAuthority : IRfc3161TimestampApi, IDisposable
{
    /// <summary>The synthetic TSA RSA key size.</summary>
    private const int KeySize = 2048;

    /// <summary>The ephemeral TSA certificate and its private key.</summary>
    private readonly X509Certificate2 _certificate;

    /// <summary>Initializes a new instance of the <see cref="VsixTestTimestampAuthority"/> class.</summary>
    internal VsixTestTimestampAuthority()
    {
        using var key = RSA.Create(KeySize);
        var request = new CertificateRequest("CN=SafeSign VSIX Test TSA", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new("1.3.6.1.5.5.7.3.8")], critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        var now = TimeProvider.System.GetUtcNow();
        _certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
    }

    /// <inheritdoc/>
    public async Task<HttpResponseMessage> TimestampAsync(string path, HttpContent request, CancellationToken cancellationToken)
    {
        var bytes = await request.ReadAsByteArrayAsync(cancellationToken);
        await Assert.That(Rfc3161TimestampRequest.TryDecode(bytes, out var timestampRequest, out _)).IsTrue();
        var info = BuildInfo(timestampRequest!);
        var cms = new SignedCms(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), info), detached: false);
        var signer = new CmsSigner(_certificate) { IncludeOption = X509IncludeOption.EndCertOnly };
        _ = signer.SignedAttributes.Add(new AsnEncodedData(new Oid(CmsOids.SigningCertificateV2), CmsAttributes.EncodeSigningCertificateV2Value(_certificate)));
        cms.ComputeSignature(signer);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                writer.WriteInteger(0);
            }

            writer.WriteEncodedValue(cms.Encode());
        }

        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(writer.Encode()) };
        response.Content.Headers.ContentType = new("application/timestamp-reply");
        return response;
    }

    /// <inheritdoc/>
    public void Dispose() => _certificate.Dispose();

    /// <summary>Encodes timestamp information from the actual request's hash and nonce.</summary>
    /// <param name="request">The parsed RFC 3161 request.</param>
    /// <returns>The DER timestamp information.</returns>
    private static byte[] BuildInfo(Rfc3161TimestampRequest request)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(1);
            writer.WriteObjectIdentifier("1.3.6.1.4.1.99999.1");
            using (writer.PushSequence())
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(request.HashAlgorithmId.Value!);
                    writer.WriteNull();
                }

                writer.WriteOctetString(request.GetMessageHash().Span);
            }

            writer.WriteInteger(1);
            writer.WriteGeneralizedTime(TimeProvider.System.GetUtcNow(), omitFractionalSeconds: true);
            if (request.GetNonce() is { } nonce)
            {
                writer.WriteInteger(nonce.Span);
            }
        }

        return writer.Encode();
    }
}
