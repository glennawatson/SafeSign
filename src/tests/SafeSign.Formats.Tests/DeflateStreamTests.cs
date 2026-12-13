// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.IO.Compression;
using SafeSign.Formats.Compression;

namespace SafeSign.Formats.Tests;

/// <summary>Checks raw Deflate interoperability and APPX block boundaries.</summary>
public sealed class DeflateStreamTests
{
    /// <summary>Checks each compression level, empty streams and undersized output buffers.</summary>
    /// <returns>The stream checks.</returns>
    [Test]
    public Task CompressionLevelsProduceReadableStreams() => VerifyStreamsAsync("Deflate example"u8.ToArray());

    /// <summary>Decodes library output using the platform stream reader rather than the span decoder.</summary>
    /// <param name="input">The bytes to compress.</param>
    /// <returns>The interoperability checks.</returns>
    internal static async Task VerifyStreamsAsync(byte[] input)
    {
        foreach (var level in new[] { CompressionLevel.Fastest, CompressionLevel.SmallestSize, CompressionLevel.NoCompression, CompressionLevel.Optimal })
        {
            var compressed = DeflateCodec.CompressRaw(input, level);
            await using var buffer = new MemoryStream(compressed);
            await using var reader = new DeflateStream(buffer, CompressionMode.Decompress);
            await using var output = new MemoryStream();
            await reader.CopyToAsync(output, CancellationToken.None);
            await Assert.That(output.ToArray().AsSpan().SequenceEqual(input)).IsTrue();
        }

        var empty = DeflateCodec.CompressAppxBlocks([], out var hashes, out var sizes);
        await Assert.That(hashes).IsEmpty();
        await Assert.That(sizes).IsEmpty();
        await Assert.That(DeflateCodec.DecompressRaw(empty)).IsEmpty();
        await Assert.That(DeflateCodec.DecompressRaw([])).IsEmpty();
#if NET11_0_OR_GREATER
        _ = Assert.Throws<InvalidOperationException>(() => DeflateCodec.CompressInto(input, [], CompressionLevel.Optimal));
        using var final = new DeflateEncoder(new ZLibCompressionOptions());
        _ = Assert.Throws<InvalidOperationException>(() => DeflateCodec.WriteAppxBlock(final, input, [], isFinal: true));
        using var middle = new DeflateEncoder(new ZLibCompressionOptions());
        var tooSmall = new byte[1];
        var failure = Assert.Throws<InvalidOperationException>(() => DeflateCodec.WriteAppxBlock(middle, input, tooSmall, isFinal: false));
        await Assert.That(failure!.Message).Contains("flush marker");
        var truncated = DeflateCodec.CompressRaw(input);
        _ = Assert.Throws<InvalidDataException>(() => DeflateCodec.DecompressRaw(truncated.AsSpan(0, truncated.Length - 1)));
#endif
    }
}
