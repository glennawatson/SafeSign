// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Xml.Linq;
using SafeSign.Signing;
using SafeSign.Signing.Cms;

namespace SafeSign.Formats.Vsix;

/// <summary>Embeds Visual Studio-compatible OPC timestamps.</summary>
public sealed partial class VsixFileSigner
{
    /// <summary>Adds a verified RFC 3161 token in the Visual Studio OPC timestamp format.</summary>
    /// <param name="signature">The package signature XML.</param>
    /// <param name="session">The signing session and optional timestamp settings.</param>
    /// <param name="cancellationToken">Cancels the timestamp request.</param>
    /// <returns>A task that completes when the optional timestamp has been added.</returns>
    private static async ValueTask AddTimestampAsync(
        XElement signature,
        SigningSession session,
        CancellationToken cancellationToken)
    {
        if (session.Timestamp is not { } timestamp)
        {
            return;
        }

        // Visual Studio's OPC timestamp covers the raw XML signature value.
        var signatureBytes = Convert.FromBase64String(signature.Element(Ds + "SignatureValue")!.Value);
        var token = await Rfc3161TimestampClient.RequestAsync(timestamp, signatureBytes, cancellationToken).ConfigureAwait(false);
        signature.Add(new XElement(
            Ds + "Object",
            new XElement(
                Opc + "TimeStamp",
                new XAttribute("Id", "idSignatureTimestamp"),
                new XElement(Opc + "EncodedTime", Convert.ToBase64String(token)))));
    }
}
