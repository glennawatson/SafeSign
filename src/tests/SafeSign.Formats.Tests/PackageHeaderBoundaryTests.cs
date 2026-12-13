// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Binary;
using SafeSign.Formats.Appx;
using SafeSign.Formats.Cab;

namespace SafeSign.Formats.Tests;

/// <summary>Checks the signed content boundaries recorded in NAVX and cabinet headers.</summary>
public sealed class PackageHeaderBoundaryTests
{
    /// <summary>Checks signed length, optional trailers, and format recognition for NAVX.</summary>
    /// <returns>The header checks.</returns>
    [Test]
    public Task NavxSizeDoesNotIncludeTrailer() => VerifyNavxAsync("contents"u8.ToArray());

    /// <summary>Checks the cabinet size, folder table, and Authenticode reserve fields.</summary>
    [Test]
    public void CabinetValidatesItsDeclaredRanges() => VerifyCab("contents"u8.ToArray());

    /// <summary>Checks that both magic markers and the available content determine the NAVX signing range.</summary>
    /// <param name="body">The package contents.</param>
    /// <returns>The header checks.</returns>
    internal static async Task VerifyNavxAsync(byte[] body)
    {
        var signer = new NavxFileSigner();
        var name = $"sample.{signer.Name}";
        byte[] data = [.. new byte[NavxFileSigner.NavxHeaderLength], .. body];
        _ = Assert.Throws<InvalidDataException>(() => NavxFileSigner.ReadUnsignedLength(data.AsSpan(1, NavxFileSigner.NavxHeaderLength - 1)));
        await Assert.That(signer.CanSign(new(name, data))).IsFalse();
        "NAVX"u8.CopyTo(data);
        await Assert.That(signer.CanSign(new(name, data))).IsFalse();
        "NAVX"u8.CopyTo(data.AsSpan(NavxFileSigner.SecondMagicOffset));
        await Assert.That(signer.CanSign(new(name, data))).IsTrue();
        await Assert.That(signer.CanSign(new("sample.zip", data))).IsFalse();
        foreach (var invalid in new[] { -1, body.Length + 1, int.MaxValue })
        {
            BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(NavxFileSigner.ContentSizeOffset), invalid);
            _ = Assert.Throws<InvalidDataException>(() => NavxFileSigner.ReadUnsignedLength(data));
        }

        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(NavxFileSigner.ContentSizeOffset), body.Length);
        await Assert.That(NavxFileSigner.ReadUnsignedLength(data)).IsEqualTo(data.Length);
        await Assert.That(NavxFileSigner.ReadUnsignedLength([.. data, 0])).IsEqualTo(data.Length);
    }

    /// <summary>Checks rejection of unsupported cabinet layouts before an archive is signed.</summary>
    /// <param name="payload">The bytes following the fixed header.</param>
    internal static void VerifyCab(byte[] payload)
    {
        const int headerBytes = 36;
        const int size = 8;
        const int flags = 30;
        const int folders = 26;
        const int reservedFlag = 4;
        const int nextCabinetFlag = 2;
        const int reserveLength = 20;
        const int folderReserve = 38;
        const int blockReserve = 39;
        byte[] cab = [.. new byte[headerBytes + sizeof(uint) + reserveLength], .. payload];
        _ = Assert.Throws<InvalidDataException>(static () => CabFileSigner.PrepareUnsignedWithReserve([]));
        _ = Assert.Throws<InvalidDataException>(() => CabFileSigner.PrepareUnsignedWithReserve(cab));
        "MSCF"u8.CopyTo(cab);
        foreach (var (field, value) in new (int Field, int Value)[]
        {
            (flags, 1), (flags, nextCabinetFlag), (size, 0), (size, cab.Length + 1), (folders, ushort.MaxValue),
        })
        {
            var bytes = cab.ToArray();
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(size), cab.Length);
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(field), value);
            _ = Assert.Throws<InvalidDataException>(() => CabFileSigner.PrepareUnsignedWithReserve(bytes));
        }

        cab[flags] = reservedFlag;
        BinaryPrimitives.WriteInt32LittleEndian(cab.AsSpan(size), headerBytes);
        _ = Assert.Throws<InvalidDataException>(() => CabFileSigner.PrepareUnsignedWithReserve(cab));
        BinaryPrimitives.WriteInt32LittleEndian(cab.AsSpan(size), cab.Length);
        cab[headerBytes] = reserveLength;
        foreach (var field in new[] { headerBytes, folderReserve, blockReserve })
        {
            var bytes = cab.ToArray();
            bytes[field]++;
            _ = Assert.Throws<InvalidDataException>(() => CabFileSigner.PrepareUnsignedWithReserve(bytes));
        }
    }
}
