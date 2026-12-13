// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;

namespace SafeSign.Tests.NonPqc;

/// <summary>Creates disposable signing keys for formats and providers that require classical algorithms.</summary>
internal static class EphemeralSigningKeys
{
    /// <summary>Creates a fresh key for RSA signature compatibility tests.</summary>
    /// <returns>An RSA key owned by the caller.</returns>
    internal static RSA CreateRsa()
    {
        const int keySizeInBits = 2048;
        return RSA.Create(keySizeInBits);
    }

    /// <summary>Creates a fresh P-256 key for ECDSA signature compatibility tests.</summary>
    /// <returns>An ECDSA key owned by the caller.</returns>
    internal static ECDsa CreateP256() => ECDsa.Create(ECCurve.NamedCurves.nistP256);
}
