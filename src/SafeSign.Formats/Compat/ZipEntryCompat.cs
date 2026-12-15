// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.IO.Compression;
using System.Runtime.CompilerServices;

namespace SafeSign.Formats.Compat;

/// <summary>ZIP entry members that differ between the target frameworks.</summary>
internal static class ZipEntryCompat
{
    /// <summary>Gets whether an entry is encrypted.</summary>
    /// <param name="entry">The entry.</param>
    /// <returns>True when the entry needs a password. .NET 10 cannot tell, and reads the stored bytes as they are.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool IsEncrypted(ZipArchiveEntry entry)
    {
#if NET11_0_OR_GREATER
        return entry.IsEncrypted;
#else
        _ = entry;
        return false;
#endif
    }
}
