// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Binary;
using SafeSign.Formats.CompoundFile;

namespace SafeSign.Formats.Tests;

/// <summary>Verifies allocation table bounds independently of the compound file writer.</summary>
public sealed class CompoundFileReaderTests
{
    /// <summary>The offset of the FAT sector count in an MS-CFB header.</summary>
    private const int FatCountOffset = 44;

    /// <summary>Checks truncated files and incomplete sector location tables.</summary>
    /// <param name="incomplete">Whether the file lacks locations rather than sectors.</param>
    /// <returns>The header checks.</returns>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public Task DeclaredFatMustFitTheFile(bool incomplete) => VerifyDeclaredFatAsync(incomplete, 1);

    /// <summary>Checks out-of-range indices, reserved markers and a truncated mini stream with small in-memory tables.</summary>
    /// <param name="start">The first sector requested.</param>
    /// <param name="marker">The table entry.</param>
    /// <param name="mini">Whether to use mini sectors.</param>
    /// <returns>The bounds checks.</returns>
    [Test]
    [Arguments(1U, CompoundFileFormat.EndOfChain, false)]
    [Arguments(0U, CompoundFileFormat.FatSector, false)]
    [Arguments(1U, CompoundFileFormat.EndOfChain, true)]
    [Arguments(0U, CompoundFileFormat.Free, true)]
    [Arguments(0U, CompoundFileFormat.EndOfChain, true)]
    public Task RejectsInvalidSector(uint start, uint marker, bool mini) => VerifyInvalidSectorAsync(start, marker, mini);

    /// <summary>Checks that the declared table fits the file and is completely represented.</summary>
    /// <param name="incomplete">Whether the file has room but lacks the extra table entries.</param>
    /// <param name="extra">How many table sectors exceed the header slots.</param>
    /// <returns>The diagnostic checks.</returns>
    internal static async Task VerifyDeclaredFatAsync(bool incomplete, int extra)
    {
        var file = CompoundFileWriter.Write(new("Root Entry", default, default, []), CancellationToken.None);
        var declaredSectors = CompoundFileFormat.HeaderDifatCount + extra;
        if (incomplete)
        {
            Array.Resize(ref file, CompoundFileFormat.HeaderSize * (declaredSectors + 1));
        }

        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(FatCountOffset), (uint)declaredSectors);
        var error = Assert.Throws<InvalidDataException>(() => _ = CompoundFileReader.Read(file));
        await Assert.That(error!.Message).Contains(incomplete ? "incomplete" : "more allocation-table sectors");
    }

    /// <summary>Checks that invalid sector links fail without reading outside the supplied bytes.</summary>
    /// <param name="start">The requested sector.</param>
    /// <param name="marker">The sector link.</param>
    /// <param name="mini">Whether the chain uses mini sectors.</param>
    /// <returns>The chain checks.</returns>
    internal static async Task VerifyInvalidSectorAsync(uint start, uint marker, bool mini)
    {
        uint[] table = [marker];
        var image = new CompoundFileImage(default, default, table, table, [], []);
        var error = Assert.Throws<InvalidDataException>(() => _ = mini
            ? CompoundFileReader.ReadMiniChain(image, start)
            : CompoundFileReader.ReadChain(default, image.Header, table, start));
        await Assert.That(error!.Message).Contains("chain is malformed");
    }
}
