// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace SafeSign.Formats.Tests;

/// <summary>Checks VSIX timestamp binding using an ephemeral offline authority.</summary>
public sealed partial class VsixFileSignerTests
{
    /// <summary>Verifies existing relationship transforms and each supported RSA digest with WindowsBase.</summary>
    /// <param name="algorithm">The digest algorithm.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    [Arguments("SHA256")]
    [Arguments("SHA384")]
    [Arguments("SHA512")]
    public Task ExistingRelationships_Verify(string algorithm) =>
        VerifyPackageAsync("relationships payload"u8.ToArray(), relationships: true, algorithm: algorithm);

    /// <summary>Embeds an RFC 3161 token over the signature value while retaining OPC validity.</summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public Task Timestamp_CoversSignatureValue() => VerifyPackageAsync("timestamped payload"u8.ToArray(), timestamp: true);
}
