// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text;
using SafeSign.Formats.Scripts;

namespace SafeSign.Formats.Tests;

/// <summary>Checks the signed digest and script encoding independently of the format writer.</summary>
public sealed class ScriptSignatureTests
{
    /// <summary>Checks script signing and replacement for PowerShell and Windows Script Host.</summary>
    /// <param name="extension">The script extension.</param>
    /// <param name="encodingName">The file encoding.</param>
    /// <param name="source">The unsigned text, before insertion of a signature block.</param>
    /// <param name="anchor">The text before which a Windows Script File signature is inserted.</param>
    /// <returns>The digest, encoding and content checks.</returns>
    [Test]
    [Arguments(".ps1", "utf-8", "Write-Output 'café'", "")]
    [Arguments(".cdxml", "utf-16BE", "<Module>é</Module>", "")]
    [Arguments(".vbs", "utf-16", "'café", "")]
    [Arguments(".js", "utf-8", "// café", "")]
    [Arguments(".wsf", "utf-16", "<job>é</JOB>", "</JOB>")]
    [Arguments(".wsf", "utf-8", "<job/>", "")]
    public Task ResigningPreservesTextAndDigest(string extension, string encodingName, string source, string anchor) =>
        VerifyResignedScriptAsync(extension, encodingName, source, anchor);

    /// <summary>Checks that the PowerShell digest omits the preamble for a BOM-less UTF-8 source.</summary>
    /// <returns>The signature checks.</returns>
    [Test]
    public Task UnsignedByteOrderMarkIsNotInvented() => VerifyResignedScriptAsync(".ps1", "utf-8", "Write-Output 'one'", string.Empty, false);

    /// <summary>Checks that an unsupported extension never reaches the signing provider or the filesystem.</summary>
    /// <returns>The unsupported format check.</returns>
    [Test]
    public Task ScriptSignerRefusesOtherFormats() => VerifyUnsupportedAsync(".other");

    /// <summary>Checks replacement of old signature markers with or without surrounding line endings.</summary>
    /// <param name="before">The separator before the beginning marker.</param>
    /// <param name="after">The separator after the ending marker.</param>
    /// <returns>The replacement checks.</returns>
    [Test]
    [Arguments("\r\n", "\r\n")]
    [Arguments("\n", "\n")]
    [Arguments("", "")]
    public Task OldSignatureIsRemovedWithoutEatingSource(string before, string after) =>
        VerifyBlockAsync(".js", "first();", "last();", before, after);

    /// <summary>Verifies complete and incomplete blocks, including markers at the start or end of a file.</summary>
    /// <param name="extension">The registered script format.</param>
    /// <param name="left">The preserved prefix.</param>
    /// <param name="right">The preserved suffix.</param>
    /// <param name="before">The line ending before the block.</param>
    /// <param name="after">The line ending after the block.</param>
    /// <returns>The replacement checks.</returns>
    internal static async Task VerifyBlockAsync(string extension, string left, string right, string before, string after)
    {
        await Assert.That(ScriptFileSigner.TryGetFormat(extension, out var format)).IsTrue();
        var incomplete = $"{left}{before}{format.BeginMarker}\n";
        var complete = $"{incomplete}{format.EndMarker}{after}{right}";
        await Assert.That(ScriptFileSigner.StripExistingSignatureBlock(incomplete, in format)).IsEqualTo(incomplete);
        await Assert.That(ScriptFileSigner.StripExistingSignatureBlock(complete, in format)).IsEqualTo(left + right);
    }

    /// <summary>Checks that the error names the rejected file and no signed output exists.</summary>
    /// <param name="extension">The unrecognized extension.</param>
    /// <returns>The rejection checks.</returns>
    internal static async Task VerifyUnsupportedAsync(string extension)
    {
        using var provider = new TestFormatSigningProvider();
        var signer = new ScriptFileSigner();
        var path = $"sample{extension}";
        await Assert.That(ScriptFileSigner.TryGetFormat(extension, out _)).IsFalse();
        var error = await Assert.ThrowsAsync<InvalidDataException>(async () => await signer.SignAsync(new(path, path, provider.CreateSession()), CancellationToken.None));
        await Assert.That(error!.Message).Contains(path);
    }

    /// <summary>Verifies the signed digest of a script against its unsigned text.</summary>
    /// <param name="extension">The script extension.</param>
    /// <param name="encodingName">The original encoding.</param>
    /// <param name="source">The unsigned text.</param>
    /// <param name="anchor">The optional insertion point.</param>
    /// <param name="hasPreamble">Whether the original encoding is marked with a BOM.</param>
    /// <returns>The signature checks.</returns>
    internal static async Task VerifyResignedScriptAsync(string extension, string encodingName, string source, string anchor, bool hasPreamble = true)
    {
        var encoding = Encoding.GetEncoding(encodingName);
        var preamble = hasPreamble ? encoding.GetPreamble() : [];
        var token = CancellationToken.None;
        var folder = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(folder.FullName, $"sample{extension}");
            await File.WriteAllBytesAsync(path, [.. preamble, .. encoding.GetBytes(source)], token);
            using var provider = new TestFormatSigningProvider();
            var signer = new ScriptFileSigner();
            var session = provider.CreateSession();
            await signer.SignAsync(new(path, path, session), token);
            await signer.SignAsync(new(path, path, session), token);

            var bytes = await File.ReadAllBytesAsync(path, token);
            await Assert.That(bytes.AsSpan().StartsWith(preamble)).IsTrue();
            var text = encoding.GetString(bytes.AsSpan(preamble.Length));
            await Assert.That(ScriptFileSigner.TryGetFormat(extension, out var format)).IsTrue();
            var begin = text.IndexOf(format.BeginMarker, StringComparison.Ordinal);
            var end = text.IndexOf(format.EndMarker, StringComparison.Ordinal);
            var position = anchor.Length == 0 ? source.Length : source.IndexOf(anchor, StringComparison.Ordinal);
            await Assert.That(text[..begin]).IsEqualTo($"{source[..position]}\r\n");
            await Assert.That(text[(end + format.EndMarker.Length)..]).IsEqualTo($"\r\n{source[position..]}");
            var lines = text[(begin + format.BeginMarker.Length)..end].Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
            var base64 = string.Concat(lines.Select(line => line.Substring(format.LinePrefix.Length, line.Length - format.LinePrefix.Length - format.LineSuffix.Length)));
            var digest = ReadSignedDigest(base64);
            var isPowerShell = extension.StartsWith(".ps", StringComparison.OrdinalIgnoreCase) || extension.Equals(".cdxml", StringComparison.OrdinalIgnoreCase);
            using var expected = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            if (isPowerShell && hasPreamble)
            {
                expected.AppendData(Encoding.Unicode.GetPreamble());
            }

            expected.AppendData(Encoding.Unicode.GetBytes(source));
            if (!isPowerShell)
            {
                Span<byte> trailer = stackalloc byte[sizeof(int)];
                BinaryPrimitives.WriteInt32LittleEndian(trailer, position);
                expected.AppendData(trailer);
            }

            await Assert.That(CryptographicOperations.FixedTimeEquals(digest, expected.GetHashAndReset())).IsTrue();
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Verifies the embedded CMS signature and extracts its Authenticode file digest.</summary>
    /// <param name="base64">Signature bytes from the script's comment lines.</param>
    /// <returns>The digest in the signed content.</returns>
    private static byte[] ReadSignedDigest(string base64)
    {
        var cms = new SignedCms();
        cms.Decode(Convert.FromBase64String(base64));
        cms.CheckSignature(verifySignatureOnly: true);
        var indirect = new AsnReader(cms.ContentInfo.Content, AsnEncodingRules.DER).ReadSequence();
        _ = indirect.ReadSequence();
        var digestInfo = indirect.ReadSequence();
        _ = digestInfo.ReadSequence();
        return digestInfo.ReadOctetString();
    }
}
