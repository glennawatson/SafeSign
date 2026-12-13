// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SafeSign.Formats.Rpm;
using SafeSign.Tests.NonPqc;

namespace SafeSign.Formats.Tests;

/// <summary>Checks RPM's big-endian index, numeric alignment, and entry bounds.</summary>
public sealed class RpmHeaderTests
{
    /// <summary>The RPM header prefix and each index record contain four 32-bit fields.</summary>
    private const int RecordSize = 16;

    /// <summary>The first ordinary tag in the test header.</summary>
    private const int FirstTag = 1000;

    /// <summary>Checks all wire integer widths and truncated header diagnostics.</summary>
    /// <returns>The header checks.</returns>
    [Test]
    public Task NumericTypesRoundTrip() => VerifyAsync("RPM bytes"u8.ToArray());

    /// <summary>Checks when the IMA key identifier can use the certificate's subject key identifier.</summary>
    /// <returns>The identifier checks.</returns>
    [Test]
    public async Task ImaKeyIdUsesTheLastFourBytes()
    {
        await VerifyKeyIdAsync([1]);
        await VerifyKeyIdAsync("abcd"u8.ToArray());
        await VerifyKeyIdAsync("0123456789"u8.ToArray());
    }

    /// <summary>Compares the IMA key identifier with the X.509 extension or the platform's public key hash.</summary>
    /// <param name="identifier">The deliberately chosen subject key identifier bytes.</param>
    /// <returns>The key identifier checks.</returns>
    internal static async Task VerifyKeyIdAsync(byte[] identifier)
    {
        using var key = EphemeralSigningKeys.CreateP256();
        var request = new CertificateRequest("CN=IMA Test", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(identifier, critical: false));
        var now = TimeProvider.System.GetUtcNow();
        using var cert = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        var expected = identifier.Length >= sizeof(uint) ? identifier : new X509SubjectKeyIdentifierExtension(cert.PublicKey, critical: false).SubjectKeyIdentifierBytes.ToArray();
        await Assert.That(RpmFileSigner.ComputeKeyId(cert).AsSpan().SequenceEqual(expected.AsSpan(^sizeof(uint)))).IsTrue();
    }

    /// <summary>Verifies byte-level numeric alignment and that every decoded field has its original data.</summary>
    /// <param name="payload">The bytes to place before the aligned integers.</param>
    /// <returns>The header checks.</returns>
    internal static async Task VerifyAsync(byte[] payload)
    {
        SortedDictionary<int, RpmHeaderEntry> entries = new()
        {
            [FirstTag] = new(RpmHeaderCodec.TypeBinary, payload.Length, payload),
            [FirstTag + sizeof(short)] = new(RpmHeaderCodec.TypeInt16, 1, Convert.FromHexString("1234")),
            [FirstTag + sizeof(long)] = new(RpmHeaderCodec.TypeInt64, 1, Convert.FromHexString("0001020304050607")),
        };
        var header = RpmHeaderCodec.WriteHeader(entries, RpmHeaderCodec.RegionImmutable);
        var actual = RpmHeaderCodec.ReadHeader(header);
        await Assert.That(RpmHeaderCodec.HeaderLength(header, 0)).IsEqualTo(header.Length);
        foreach (var (tag, expected) in entries)
        {
            await Assert.That(actual[tag].Data.Span.SequenceEqual(expected.Data.Span)).IsTrue();
            await Assert.That(actual[tag].Count).IsEqualTo(expected.Count);
            await Assert.That(actual[tag].Type).IsEqualTo(expected.Type);
        }

        const int offsetField = 8;
        const int first = RecordSize + RecordSize;
        var shortOffset = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(first + RecordSize + offsetField));
        var longOffset = BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(first + RecordSize + RecordSize + offsetField));
        await Assert.That(shortOffset % sizeof(short)).IsZero();
        await Assert.That(longOffset % sizeof(long)).IsZero();
        CheckEntryBounds(header, first);
    }

    /// <summary>Checks invalid index fields using only small local fixtures.</summary>
    /// <param name="header">The complete RPM header.</param>
    /// <param name="first">The first non-region index record.</param>
    private static void CheckEntryBounds(byte[] header, int first)
    {
        const int offset = 8;
        const int count = 12;
        _ = Assert.Throws<InvalidDataException>(() => RpmHeaderCodec.HeaderLength(header, -1));
        _ = Assert.Throws<InvalidDataException>(() => RpmHeaderCodec.HeaderLength(header, header.Length));
        foreach (var (field, value) in new (int Offset, int Value)[]
        {
            (0, 0), (offset, -1), (count, -1), (count, header.Length), (first + offset, -1), (first + count, -1), (first + count, header.Length),
        })
        {
            var copy = header.ToArray();
            BinaryPrimitives.WriteInt32BigEndian(copy.AsSpan(field), value);
            _ = Assert.Throws<InvalidDataException>(() => RpmHeaderCodec.ReadHeader(copy));
        }

        SortedDictionary<int, RpmHeaderEntry> text = new() { [FirstTag] = RpmHeaderCodec.CreateString("A") };
        var wrongString = RpmHeaderCodec.WriteHeader(text, RpmHeaderCodec.RegionImmutable);
        wrongString.AsSpan(first + RecordSize).Fill(byte.MaxValue);
        _ = Assert.Throws<InvalidDataException>(() => RpmHeaderCodec.ReadHeader(wrongString));
    }
}
