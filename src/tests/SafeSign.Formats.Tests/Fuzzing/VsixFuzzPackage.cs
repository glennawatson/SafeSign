// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Diagnostics;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>A generated package.</summary>
/// <param name="Parts">The payload parts.</param>
/// <param name="RelationshipsPart">The name of the existing root relationships part, or empty for none.</param>
/// <param name="ExistingRelationship">Whether that part already lists relationships.</param>
/// <param name="RootOverride">Whether the content types name the root relationships part.</param>
/// <param name="Prefixed">Whether the content types use a namespace prefix.</param>
/// <param name="FlipCase">Whether declared names differ from the archive only in case.</param>
[DebuggerDisplay("{Parts.Length} parts")]
internal sealed record VsixFuzzPackage(
    VsixFuzzPart[] Parts,
    string RelationshipsPart,
    bool ExistingRelationship,
    bool RootOverride,
    bool Prefixed,
    bool FlipCase);
