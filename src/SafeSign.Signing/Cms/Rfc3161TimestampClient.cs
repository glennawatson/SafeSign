// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

namespace SafeSign.Signing.Cms;

/// <summary>Requests RFC 3161 timestamp tokens through a Refit client and checks them before use.</summary>
public static class Rfc3161TimestampClient
{
    /// <summary>The nonce length; 64 bits is enough to bind the response to this request.</summary>
    private const int NonceLength = 8;

    /// <summary>Maximum size of a timestamp token and its certificate chain.</summary>
    private const int MaxTimestampBytes = 16 * 1024 * 1024;

    /// <summary>Gets the request media type from RFC 3161 section 3.4.</summary>
    private static string QueryMediaType => "application/timestamp-query";

    /// <summary>Gets the response media type from RFC 3161 section 3.4.</summary>
    private static string ReplyMediaType => "application/timestamp-reply";

    /// <summary>Timestamps a signature value.</summary>
    /// <param name="settings">The authority, digest algorithm, and Refit transport.</param>
    /// <param name="signature">The signature value the token vouches for.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The token as an encoded CMS <c>ContentInfo</c>.</returns>
    /// <exception cref="CryptographicException">The authority's reply is not a valid token for this request.</exception>
    public static async ValueTask<byte[]> RequestAsync(
        TimestampSettings settings,
        ReadOnlyMemory<byte> signature,
        CancellationToken cancellationToken)
    {
        var hash = new byte[DigestAlgorithms.Length(settings.DigestAlgorithm)];
        _ = CryptographicOperations.HashData(settings.DigestAlgorithm, signature.Span, hash);
        var nonce = RandomNumberGenerator.GetBytes(NonceLength);
        var request = Rfc3161TimestampRequest.CreateFromHash(hash, settings.DigestAlgorithm, nonce: nonce, requestSignerCertificates: true);

        using var content = new ByteArrayContent(request.Encode());
        content.Headers.ContentType = new(QueryMediaType);
        var path = settings.Authority.PathAndQuery.TrimStart('/');
        using var response = await settings.Api.TimestampAsync(path, content, cancellationToken).ConfigureAwait(false);
        _ = response.EnsureSuccessStatusCode();
        if (response.Content.Headers.ContentType?.MediaType is { } mediaType
            && !string.Equals(mediaType, ReplyMediaType, StringComparison.OrdinalIgnoreCase))
        {
            throw new CryptographicException($"The timestamp authority did not return '{ReplyMediaType}'. Check the timestamp URL.");
        }

        await response.Content.LoadIntoBufferAsync(MaxTimestampBytes, cancellationToken).ConfigureAwait(false);
        var reply = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);

        // ProcessResponse checks the status, the nonce and the message imprint against this request.
        var token = request.ProcessResponse(reply, out _);
        return EncodeVerifiedToken(token, hash, settings.DigestAlgorithm);
    }

    /// <summary>Encodes a timestamp for embedding only if its signature vouches for the supplied hash.</summary>
    /// <param name="token">The decoded timestamp.</param>
    /// <param name="hash">The expected signature imprint.</param>
    /// <param name="algorithm">The imprint algorithm.</param>
    /// <returns>The signed CMS bytes.</returns>
    /// <exception cref="CryptographicException">The timestamp signature or imprint does not match.</exception>
    internal static byte[] EncodeVerifiedToken(Rfc3161TimestampToken token, ReadOnlySpan<byte> hash, HashAlgorithmName algorithm)
    {
        if (!token.VerifySignatureForHash(hash, algorithm, out _))
        {
            throw new CryptographicException("The timestamp token does not verify against its signing certificate.");
        }

        return token.AsSignedCms().Encode();
    }
}
