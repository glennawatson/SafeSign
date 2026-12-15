// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using SafeSign.Signing;
using SafeSign.Signing.Cms;

namespace SafeSign.Formats.Vsix;

/// <summary>Embeds Visual Studio-compatible OPC timestamps.</summary>
public sealed partial class VsixFileSigner
{
    /// <summary>Requests a verified RFC 3161 token for the raw OPC signature value.</summary>
    /// <param name="signature">The signature bytes returned by the signing provider.</param>
    /// <param name="session">The signing session and optional timestamp settings.</param>
    /// <param name="cancellationToken">Cancels the timestamp request.</param>
    /// <returns>The encoded token when timestamping is configured.</returns>
    private static async ValueTask<byte[]?> CreateTimestampAsync(
        byte[] signature,
        SigningSession session,
        CancellationToken cancellationToken) =>
        session.Timestamp is { } timestamp
            ? await Rfc3161TimestampClient.RequestAsync(timestamp, signature, cancellationToken).ConfigureAwait(false)
            : null;
}
