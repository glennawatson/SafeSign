// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Diagnostics;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>One part of a generated package.</summary>
/// <param name="Name">The archive entry name.</param>
/// <param name="Content">The part bytes.</param>
/// <param name="Stored">Whether the entry is stored without compression.</param>
/// <param name="Overridden">Whether the content types name this part.</param>
[DebuggerDisplay("{Name}")]
internal sealed record VsixFuzzPart(string Name, byte[] Content, bool Stored, bool Overridden);
