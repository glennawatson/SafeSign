// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Formats.Asn1;
using System.Security.Cryptography;
using CsCheck;
using SafeSign.Signing.Cms;

namespace SafeSign.Signing.Tests.Fuzzing;

/// <summary>Checks digest identifiers against the platform hash implementation.</summary>
public sealed class DigestIdentifierFuzzTests
{
    /// <summary>Checks that no generated signature passes verification with a key agreement certificate.</summary>
    /// <returns>The signature checks.</returns>
    [Test]
    public Task AgreementKeyRejectsAnySignature() =>
        Gen.Select(Gen.Byte.Array[1, 16], Gen.Byte.Array[0, 64]).SampleAsync(DigestAlgorithmTests.VerifyAgreementKeyAsync, iter: 16);

    /// <summary>Checks supported spellings and both algorithm identifiers used in a signed file.</summary>
    /// <param name="algorithm">The standardized hash name.</param>
    /// <param name="ecdsaIdentifier">The object identifier for ECDSA with that hash.</param>
    [Test]
    [Arguments("SHA256", "1.2.840.10045.4.3.2")]
    [Arguments("SHA384", "1.2.840.10045.4.3.3")]
    [Arguments("SHA512", "1.2.840.10045.4.3.4")]
    public void DigestMatchesPlatform(string algorithm, string ecdsaIdentifier)
    {
        using var signer = new TestEcdsaSigningProvider();
        Gen.Select(Gen.Bool, Gen.Bool, Gen.Byte.Array[0, 512]).Sample(MatchesPlatform, iter: 16, threads: 1);

        bool MatchesPlatform(bool lowercase, bool hyphen, byte[] message)
        {
            var name = hyphen ? algorithm.Insert("SHA".Length, "-") : algorithm;
            var hash = DigestAlgorithms.Parse(lowercase ? name.ToLowerInvariant() : name);
            using var expected = IncrementalHash.CreateHash(new(algorithm));
            expected.AppendData(message);
            var writer = new AsnWriter(AsnEncodingRules.DER);
            DigestAlgorithms.WriteIdentifier(writer, hash);
            var identifier = new AsnReader(writer.Encode(), AsnEncodingRules.DER).ReadSequence();
            var oid = identifier.ReadObjectIdentifier();
            identifier.ReadNull();
            identifier.ThrowIfNotEmpty();
            writer.Reset();
            SignatureAlgorithms.WriteIdentifier(writer, signer.Certificate, hash);
            var signing = new AsnReader(writer.Encode(), AsnEncodingRules.DER).ReadSequence();
            var identifierValue = signing.ReadObjectIdentifier();
            signing.ThrowIfNotEmpty();
            var timestamp = new TimestampSettings(new($"https://time.invalid/{Convert.ToHexString(message)}"), hash);
            return hash.Name == algorithm && DigestAlgorithms.Length(hash) == expected.GetHashAndReset().Length
                && oid == Oid.FromFriendlyName(algorithm, OidGroup.HashAlgorithm).Value && identifierValue == ecdsaIdentifier
                && timestamp.DigestAlgorithm == hash && timestamp.Api is not null;
        }
    }

    /// <summary>Checks that unsupported names cannot acquire a valid length or identifier.</summary>
    [Test]
    public void UnsupportedNamesCannotBeUsed()
    {
        Gen.Byte.Array[0, 16].Sample(CheckUnsupported, iter: 32);

        static void CheckUnsupported(byte[] bytes)
        {
            var name = $"unknown-{Convert.ToHexString(bytes)}";
            _ = Assert.Throws<NotSupportedException>(() => DigestAlgorithms.Parse(name));
            _ = Assert.Throws<NotSupportedException>(() => DigestAlgorithms.Length(new(name)));
            _ = Assert.Throws<NotSupportedException>(() => DigestAlgorithms.Oid(new(name)));
        }
    }
}
