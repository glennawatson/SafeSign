// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers;
using SafeSign.Formats.Compression;

namespace SafeSign.Formats.Tests;

/// <summary>Checks both array slices and memory providers that expose a span but not an array.</summary>
public sealed class MemoryStreamSliceTests
{
    /// <summary>Checks that a stream cannot read or overwrite either sentinel surrounding a slice.</summary>
    /// <param name="arrayBacked">Whether the memory exposes its array to callers.</param>
    /// <returns>The slice checks.</returns>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public Task StreamsRespectSliceBounds(bool arrayBacked) => VerifySliceAsync("sample"u8.ToArray(), arrayBacked);

    /// <summary>Reads, then overwrites a slice and checks the surrounding bytes.</summary>
    /// <param name="payload">The data inside the slice.</param>
    /// <param name="arrayBacked">Whether to expose the array directly.</param>
    /// <returns>The stream checks.</returns>
    internal static async Task VerifySliceAsync(byte[] payload, bool arrayBacked)
    {
        byte[] buffer = [byte.MinValue, .. payload, byte.MaxValue];
        using var owner = new SpanMemory(buffer);
        var memory = (arrayBacked ? buffer.AsMemory() : owner.Memory).Slice(1, payload.Length);
        var token = CancellationToken.None;
        await using var reader = MemoryStreams.OpenRead(memory);
        var actual = new byte[payload.Length];
        await reader.ReadExactlyAsync(actual, token);
        await Assert.That(actual.AsSpan().SequenceEqual(payload)).IsTrue();
        await Assert.That(reader.ReadByte()).IsEqualTo(-1);
        await using var growable = MemoryStreams.OpenWrite(0, out var bytes);
        await growable.WriteAsync(actual, token);
        await Assert.That(bytes().AsSpan().SequenceEqual(payload)).IsTrue();
#if !NET11_0_OR_GREATER
        if (!arrayBacked && payload.Length != 0)
        {
            _ = Assert.Throws<NotSupportedException>(() => MemoryStreams.OpenFixedWrite(memory));
            return;
        }
#endif
        await using var writer = MemoryStreams.OpenFixedWrite(memory);
        var replacement = new byte[payload.Length];
        Array.Fill(replacement, byte.MaxValue);
        await writer.WriteAsync(replacement, token);
        await Assert.That(buffer.AsSpan(1, payload.Length).SequenceEqual(replacement)).IsTrue();
        await Assert.That(buffer[0]).IsEqualTo(byte.MinValue);
        await Assert.That(buffer[^1]).IsEqualTo(byte.MaxValue);
    }

    /// <summary>Wraps managed bytes without advertising an array segment.</summary>
    /// <param name="bytes">The allocated buffer.</param>
    private sealed class SpanMemory(byte[] bytes) : MemoryManager<byte>
    {
        /// <inheritdoc/>
        public override Span<byte> GetSpan() => bytes;

        /// <inheritdoc/>
        public override MemoryHandle Pin(int elementIndex = 0) => throw new NotSupportedException();

        /// <inheritdoc/>
        public override void Unpin()
        {
        }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
        }
    }
}
