// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace SafeSign.Formats.Vsix;

/// <summary>The content types an OPC package declares. Part names and extensions compare without case.</summary>
[DebuggerDisplay("VsixContentTypes: {_overrides.Count} overrides, {_defaults.Count} defaults")]
internal sealed class VsixContentTypes
{
    /// <summary>The longest part name looked up without a heap buffer.</summary>
    private const int StackNameLength = 260;

    /// <summary>The types of named parts.</summary>
    private readonly Dictionary<string, string> _overrides = [with(StringComparer.OrdinalIgnoreCase)];

    /// <summary>The types of extensions, without the leading dot.</summary>
    private readonly Dictionary<string, string> _defaults = [with(StringComparer.OrdinalIgnoreCase)];

    /// <summary>Records the type of one part.</summary>
    /// <param name="partName">The part name with its leading slash.</param>
    /// <param name="type">The content type.</param>
    /// <returns>False when the part is already declared.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal bool TryAddOverride(string partName, string type) => _overrides.TryAdd(partName, type);

    /// <summary>Records the type of an extension.</summary>
    /// <param name="extension">The declared extension.</param>
    /// <param name="type">The content type.</param>
    /// <returns>False when the extension is already declared.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal bool TryAddDefault(string extension, string type) => _defaults.TryAdd(extension.TrimStart('*', '.'), type);

    /// <summary>Finds the type of a part, preferring its own declaration over its extension's.</summary>
    /// <param name="entryName">The archive entry name.</param>
    /// <returns>The content type, or null when neither is declared.</returns>
    internal string? Resolve(string entryName)
    {
        var length = entryName.Length + 1;
        var partName = length <= StackNameLength ? stackalloc char[StackNameLength] : new char[length];
        partName[0] = '/';
        entryName.CopyTo(partName[1..]);
        if (_overrides.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(partName[..length], out var type))
        {
            return type;
        }

        var extension = Path.GetExtension(entryName.AsSpan()).TrimStart('.');
        return _defaults.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(extension, out type) ? type : null;
    }
}
