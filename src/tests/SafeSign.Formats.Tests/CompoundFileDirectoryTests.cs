// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Binary;
using SafeSign.Formats.CompoundFile;

namespace SafeSign.Formats.Tests;

/// <summary>Checks file and directory diagnostics on a small, single-stream compound file.</summary>
public sealed class CompoundFileDirectoryTests
{
    /// <summary>Checks that a rejected record identifies the affected part of the file.</summary>
    /// <param name="field">The record field to change.</param>
    /// <param name="expected">The diagnostic fragment.</param>
    /// <returns>The record checks.</returns>
    [Test]
    [Arguments("short", "not a compound file")]
    [Arguments("signature", "not a compound file")]
    [Arguments("order", "not a compound file")]
    [Arguments("shift", "sector shift")]
    [Arguments("no-directory", "no root")]
    [Arguments("root-kind", "no root")]
    [Arguments("child", "directory tree")]
    [Arguments("repeat", "directory tree")]
    [Arguments("child-kind", "unexpected type")]
    [Arguments("size", "truncated")]
    [Arguments("sector", "beyond the end")]
    public Task InvalidFieldProducesFormatError(string field, string expected) =>
        VerifyDirectoryAsync(field, expected, "one"u8.ToArray());

    /// <summary>Checks the actual file reader, with a directory positioned by the writer.</summary>
    /// <param name="field">The field to change.</param>
    /// <param name="expected">The diagnostic fragment.</param>
    /// <param name="payload">The original stream contents.</param>
    /// <returns>The validation checks.</returns>
    internal static async Task VerifyDirectoryAsync(string field, string expected, byte[] payload)
    {
        const int byteOrder = 28;
        const int sectorShift = 30;
        const int firstDirectory = 48;
        const int directoryKind = 66;
        const int firstChild = 76;
        const int fatSector = 76;
        const int streamSize = 120;
        var root = new CompoundFileEntry("Root Entry", default, default, [new("stream", default, payload, null)]);
        var file = CompoundFileWriter.Write(root, CancellationToken.None);
        var sector = BinaryPrimitives.ReadInt32LittleEndian(file.AsSpan(firstDirectory));
        var directory = (sector + 1) * CompoundFileFormat.HeaderSize;
        var child = directory + CompoundFileFormat.DirectoryEntrySize;
        var change = field switch
        {
            "signature" => (0, 0U),
            "order" => (byteOrder, 0U),
            "shift" => (sectorShift, 0U),
            "no-directory" => (firstDirectory, CompoundFileFormat.EndOfChain),
            "root-kind" => (directory + directoryKind, 0U),
            "repeat" => (directory + firstChild, 0U),
            "child" => (directory + firstChild, CompoundFileFormat.MaxRegularSector),
            "child-kind" => (child + directoryKind, 0U),
            "size" => (child + streamSize, (uint)CompoundFileFormat.MiniStreamCutoff - 1),
            "sector" => (fatSector, (uint)file.Length),
            _ => (0, 0U),
        };
        if (field is "signature" or "order" or "shift" or "root-kind" or "child-kind")
        {
            file[change.Item1] = (byte)change.Item2;
        }
        else if (field != "short")
        {
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(change.Item1), change.Item2);
        }

        var size = field == "short" ? CompoundFileFormat.HeaderSize - 1 : file.Length;
        var failure = Assert.Throws<InvalidDataException>(() => CompoundFileReader.Read(file.AsMemory(0, size)));
        await Assert.That(failure!.Message).Contains(expected);
    }
}
