// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using CsCheck;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>Checks script signing across encodings, payloads and Windows Script File insertion points.</summary>
public sealed class ScriptSignatureFuzzTests
{
    /// <summary>Number of end-to-end cases for each script family.</summary>
    private const int SigningCases = 8;

    /// <summary>Checks that extensions with unrelated generated names cannot select a script signer.</summary>
    /// <returns>The format checks.</returns>
    [Test]
    public Task UnknownExtensionsAreRejected() =>
        Gen.Byte.Array[1, 16].SampleAsync(static name => ScriptSignatureTests.VerifyUnsupportedAsync($".unmatched{Convert.ToHexString(name)}"), iter: SigningCases);

    /// <summary>Checks source preservation across independent line endings and generated surrounding text.</summary>
    /// <returns>The block checks.</returns>
    [Test]
    public Task RemovingAnOldBlockPreservesSurroundingSource()
    {
        var ending = Gen.OneOf(string.Empty, "\n", "\r\n");
        return Gen.Select(Gen.Byte.Array[0, 48], Gen.Byte.Array[0, 48], ending, ending).SampleAsync(
            static (left, right, before, after) => ScriptSignatureTests.VerifyBlockAsync(".ps1", Convert.ToHexString(left), Convert.ToHexString(right), before, after),
            iter: 64);
    }

    /// <summary>Checks that the Windows script digest covers the generated content and insertion position.</summary>
    /// <param name="extension">The script extension.</param>
    /// <returns>The generated checks.</returns>
    [Test]
    [Arguments(".ps1")]
    [Arguments(".PSM1")]
    [Arguments(".psd1")]
    [Arguments(".PS1XML")]
    [Arguments(".psc1")]
    [Arguments(".cdxml")]
    [Arguments(".vbs")]
    [Arguments(".VBE")]
    [Arguments(".js")]
    [Arguments(".wsf")]
    public Task EncodingsPreserveSignedContent(string extension) =>
        Gen.Select(Gen.OneOf("utf-8", "utf-16", "utf-16BE"), Gen.Byte.Array[0, 128], Gen.Bool).SampleAsync(
            (encoding, bytes, closeJob) =>
            {
                var anchor = closeJob && extension == ".wsf" ? "</job>" : string.Empty;
                var source = $"é{Convert.ToBase64String(bytes)}\r\n{anchor}";
                return ScriptSignatureTests.VerifyResignedScriptAsync(extension, encoding, source, anchor, encoding != "utf-8" || closeJob);
            },
            iter: SigningCases,
            threads: 1);
}
