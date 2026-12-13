// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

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

    /// <summary>Issues a certificate for an X25519 key, which can agree on a secret but cannot sign.</summary>
    /// <param name="serial">The certificate serial number.</param>
    /// <returns>The public certificate owned by the caller.</returns>
    internal static X509Certificate2 CreateKeyAgreementCertificate(byte[] serial)
    {
        // RFC 8410 SubjectPublicKeyInfo for the X25519 base point (u = 9, little endian).
        byte[] encoded = [0x30, 0x2A, 0x30, 5, 6, 3, 0x2B, 0x65, 0x6E, 3, 0x21, 0, 9, .. new byte[31]];
        var key = PublicKey.CreateFromSubjectPublicKeyInfo(encoded, out _);
        var subject = new X500DistinguishedName("CN=Key Agreement");
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        using var issuer = CreateP256();
        var now = TimeProvider.System.GetUtcNow();
        return request.Create(new("CN=Test Issuer"), X509SignatureGenerator.CreateForECDsa(issuer), now, now.AddDays(1), serial);
    }
}
