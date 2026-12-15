// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;
using TUnit.Core.Enums;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>Exercises generated VSIX payloads through an independent OPC verifier.</summary>
public sealed class VsixFileSignerFuzzTests
{
    /// <summary>The independently checked metadata refusal scenarios.</summary>
    private static readonly string[] MetadataScenarios =
    [
        "manifest", "types", "invalid-types", "invalid-root", "origin", "missing-rel-type", "reserved-type",
        "wrong-root-type", "missing-content-type", "empty-content-type", "dtd", "relationships-dtd", "trailing-types",
    ];

    /// <summary>Checks in-place transactional rejection across unsafe OPC part names.</summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public Task AmbiguousPackages_AreUnchanged() =>
        Gen.Int[0, 4].SampleAsync(
            static async index =>
            {
                string[] names = ["../escape.dll", "/absolute.dll", "folder\\escape.dll", "package/services/digital-signature/origin.psdor", "duplicate.dll"];
                for (var offset = 0; offset < names.Length; offset++)
                {
                    await VsixFileSignerTests.VerifyRejectionAsync(names[(index + offset) % names.Length]);
                }
            },
            iter: 2,
            threads: 1);

    /// <summary>Checks all malformed metadata variants alongside generated payload cases.</summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public Task InvalidMetadata_IsUnchanged() =>
        Gen.Bool.SampleAsync(
            static async _ =>
            {
                foreach (var scenario in MetadataScenarios)
                {
                    await VsixFileSignerTests.VerifyMetadataRejectionAsync(scenario);
                }

                foreach (var scenario in new[] { "hash", "ecdsa", "signature", "timestamp" })
                {
                    await VsixFileSignerTests.VerifySessionRejectionAsync(scenario);
                }

                await VsixFileSignerTests.VerifyDetectionAsync();
            },
            iter: 1,
            threads: 1);

    /// <summary>Checks preservation, standard verification and tamper detection across generated payloads.</summary>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    [RunOn(OS.Windows)] // CsCheck reports a skip thrown inside a property as a failure, so the test carries the guard.
    public Task GeneratedPackages_VerifyAndDetectTampering() =>
        Gen.Byte.Array[0, 512].SampleAsync(
            static async payload =>
            {
                await VsixFileSignerTests.VerifyPackageAsync(payload);
                await VsixFileSignerTests.VerifyPackageAsync(payload, timestamp: true);
                foreach (var algorithm in new[] { "SHA256", "SHA384", "SHA512" })
                {
                    await VsixFileSignerTests.VerifyPackageAsync(payload, relationships: true, algorithm: algorithm);
                }
            },
            iter: 2,
            threads: 1);
}
