// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Binary;
using SafeSign.Signing.Pe;

namespace SafeSign.Signing.Tests;

/// <summary>Checks the DOS, COFF, optional header and certificate directory boundaries.</summary>
public sealed class PeLayoutTests
{
    /// <summary>Checks that malformed images fail with a format error naming the bad field.</summary>
    /// <param name="field">The invalid field.</param>
    /// <param name="diagnostic">The expected diagnostic.</param>
    /// <returns>The validation checks.</returns>
    [Test]
    [Arguments("short", "MZ")]
    [Arguments("dos", "MZ")]
    [Arguments("zero", "e_lfanew")]
    [Arguments("odd", "e_lfanew")]
    [Arguments("overflow", "e_lfanew")]
    [Arguments("truncated", "end of the file")]
    [Arguments("signature", "PE signature")]
    [Arguments("optional", "magic")]
    [Arguments("directories", "directory entry")]
    [Arguments("table", "end of the file")]
    public Task InvalidHeaderIsIdentified(string field, string diagnostic) =>
        VerifyHeaderAsync(false, field, diagnostic, 1);

    /// <summary>Checks exact and out-of-range offsets without creating a 4 GiB image.</summary>
    /// <returns>The directory checks.</returns>
    [Test]
    public Task CertificateDirectoryFitsAtTheLimit() => VerifyDirectoryAsync(sizeof(ulong));

    /// <summary>Applies a single invalid field at a known PE header position.</summary>
    /// <param name="plus">Whether to use a PE32+ fixture.</param>
    /// <param name="field">The invalid field.</param>
    /// <param name="diagnostic">The expected error.</param>
    /// <param name="distance">The nonzero distance for size and offset checks.</param>
    /// <returns>The validation checks.</returns>
    internal static async Task VerifyHeaderAsync(bool plus, string field, string diagnostic, int distance)
    {
        const int pointer = 0x3C;
        const int coffAndSignature = 24;
        const int directoryBackOffset = 36;
        var image = TestPeImages.Create(plus);
        var header = BinaryPrimitives.ReadInt32LittleEndian(image.AsSpan(pointer));
        var layout = PeLayoutReader.Read(image, image.Length);
        var entry = (int)layout.CertificateEntryOffset;
        switch (field)
        {
            case "dos":
            {
                image[0] = 0;
                break;
            }

            case "zero" or "odd" or "overflow":
            {
                var invalidOffset = field switch
                {
                    "zero" => 0,
                    "odd" => distance | 1,
                    _ => int.MaxValue - 1,
                };
                BinaryPrimitives.WriteInt32LittleEndian(image.AsSpan(pointer), invalidOffset);
                break;
            }

            case "signature":
            {
                image[header] = 0;
                break;
            }

            case "optional":
            {
                BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(header + coffAndSignature), ushort.MaxValue);
                break;
            }

            case "directories":
            {
                BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(entry - directoryBackOffset), 0);
                break;
            }

            case "table":
            {
                BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(entry), (uint)image.Length);
                BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(entry + sizeof(uint)), (uint)distance);
                break;
            }
        }

        var available = field switch
        {
            "short" => pointer - 1,
            "truncated" => PeLayoutReader.RequiredHeaderLength(image) - 1,
            _ => image.Length,
        };
        var failure = Assert.Throws<InvalidDataException>(() => PeLayoutReader.Read(image.AsSpan(0, available), image.Length));
        await Assert.That(failure!.Message).Contains(diagnostic);
    }

    /// <summary>Checks directory field order, byte order and the first out-of-range offset.</summary>
    /// <param name="length">The byte length of the table.</param>
    /// <returns>The directory checks.</returns>
    internal static async Task VerifyDirectoryAsync(int length)
    {
        var offset = uint.MaxValue - (long)length;
        var bytes = PeImageSigning.EncodeCertificateDirectory(offset, length);
        await Assert.That(BinaryPrimitives.ReadUInt32LittleEndian(bytes)).IsEqualTo((uint)offset);
        await Assert.That(BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(sizeof(uint)))).IsEqualTo((uint)length);
        _ = Assert.Throws<InvalidDataException>(() => PeImageSigning.EncodeCertificateDirectory(offset + 1, length));
    }
}
