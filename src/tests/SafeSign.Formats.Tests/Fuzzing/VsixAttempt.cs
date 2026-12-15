// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Diagnostics;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>What one signing attempt did to the files.</summary>
/// <param name="Failure">The exception that escaped, or null.</param>
/// <param name="InputUnchanged">Whether the input still holds its original bytes, always true for a successful in-place signature.</param>
/// <param name="DestinationUnchanged">Whether a separate destination still holds what it held before.</param>
/// <param name="Files">The files left in the working directory.</param>
/// <param name="Signed">The signed package, or empty after a failure.</param>
/// <param name="Problem">Why the signed package does not verify, or null.</param>
[DebuggerDisplay("{Failure} {Problem}")]
internal sealed record VsixAttempt(
    Exception? Failure,
    bool InputUnchanged,
    bool DestinationUnchanged,
    int Files,
    byte[] Signed,
    string? Problem);
