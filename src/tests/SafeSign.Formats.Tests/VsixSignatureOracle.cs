// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using System.Xml.Linq;

namespace SafeSign.Formats.Tests;

/// <summary>A cross-platform check of a signed VSIX that shares no code with the signer.</summary>
internal static class VsixSignatureOracle
{
    /// <summary>The content types item name.</summary>
    private const string TypesName = "[Content_Types].xml";

    /// <summary>The separator between a part name and its content type in a manifest reference.</summary>
    private const string ContentTypeQuery = "?ContentType=";

    /// <summary>The relationship type that locates the signature origin.</summary>
    private const string OriginType = "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin";

    /// <summary>The XML signature namespace.</summary>
    private static readonly XNamespace Ds = "http://www.w3.org/2000/09/xmldsig#";

    /// <summary>Checks the package structure, the XML signature and every part digest.</summary>
    /// <param name="path">The signed package.</param>
    /// <param name="certificate">The certificate that must verify the signature.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <returns>The first problem found, or null when the package verifies.</returns>
    internal static async Task<string?> FindProblemAsync(string path, X509Certificate2 certificate, CancellationToken cancellationToken)
    {
        await using var archive = await ZipFile.OpenReadAsync(path, cancellationToken);
        var entries = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in archive.Entries)
        {
            if (!entries.TryAdd(entry.FullName, entry))
            {
                return $"Two parts are named '{entry.FullName}'.";
            }
        }

        var signatures = archive.Entries.Where(static entry => entry.FullName.EndsWith(".psdsxs", StringComparison.Ordinal)).ToArray();
        if (signatures.Length != 1)
        {
            return $"Expected one signature part, found {signatures.Length}.";
        }

        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        await using (var stream = await signatures[0].OpenAsync(cancellationToken))
        {
            document.Load(stream);
        }

        var signed = new SignedXml(document);
        signed.LoadXml(document.DocumentElement!);
        return signed.CheckSignature(certificate, verifySignatureOnly: true)
            ? await CheckManifestAsync(entries, signatures[0], XDocument.Parse(document.OuterXml), cancellationToken)
                ?? await CheckOriginAsync(entries, cancellationToken)
            : "The XML signature does not verify.";
    }

    /// <summary>Checks that the manifest lists every part once with its content type and digest.</summary>
    /// <param name="entries">The package parts by name.</param>
    /// <param name="signature">The signature part.</param>
    /// <param name="document">The signature XML.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <returns>The first problem found, or null.</returns>
    private static async Task<string?> CheckManifestAsync(
        Dictionary<string, ZipArchiveEntry> entries,
        ZipArchiveEntry signature,
        XDocument document,
        CancellationToken cancellationToken)
    {
        var references = document.Descendants(Ds + "Manifest").Single().Elements(Ds + "Reference").ToArray();
        var listed = references.Select(static reference => ((string)reference.Attribute("URI")!).Split(ContentTypeQuery)[0][1..]).Order(StringComparer.Ordinal).ToArray();
        var expected = entries.Values
            .Where(entry => entry != signature && !entry.FullName.EndsWith('/') && !string.Equals(entry.FullName, TypesName, StringComparison.OrdinalIgnoreCase))
            .Select(static entry => entry.FullName)
            .Order(StringComparer.Ordinal)
            .ToArray();
        if (!listed.SequenceEqual(expected, StringComparer.Ordinal))
        {
            return $"The manifest lists '{string.Join(", ", listed)}' instead of '{string.Join(", ", expected)}'.";
        }

        var (overrides, defaults) = await ReadTypesAsync(entries[TypesName], cancellationToken);
        foreach (var reference in references)
        {
            var uri = (string)reference.Attribute("URI")!;
            var split = uri.IndexOf(ContentTypeQuery, StringComparison.Ordinal);
            var name = uri[1..split];
            var type = overrides.TryGetValue($"/{name}", out var declared)
                ? declared
                : defaults.GetValueOrDefault(Path.GetExtension(name).TrimStart('.'));
            if (type != uri[(split + ContentTypeQuery.Length)..])
            {
                return $"The content type of '{name}' is '{type}', not '{uri}'.";
            }

            var method = (string)reference.Element(Ds + "DigestMethod")!.Attribute("Algorithm")!;
            var algorithm = method.Split('#')[^1] switch
            {
                "sha256" => HashAlgorithmName.SHA256,
                "sha384" => HashAlgorithmName.SHA384,
                _ => HashAlgorithmName.SHA512,
            };
            await using var stream = await entries[name].OpenAsync(cancellationToken);
            var digest = await CryptographicOperations.HashDataAsync(algorithm, stream, cancellationToken);
            if (Convert.ToBase64String(digest) != reference.Element(Ds + "DigestValue")!.Value)
            {
                return $"The digest of '{name}' does not match.";
            }
        }

        return null;
    }

    /// <summary>Reads the declared content types, comparing names without case as OPC requires.</summary>
    /// <param name="entry">The content types item.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>The part overrides and extension defaults.</returns>
    /// <exception cref="ArgumentException">A part or extension is declared twice.</exception>
    private static async Task<VsixDeclaredTypes> ReadTypesAsync(ZipArchiveEntry entry, CancellationToken cancellationToken)
    {
        await using var stream = await entry.OpenAsync(cancellationToken);
        var document = await XDocument.LoadAsync(stream, LoadOptions.None, cancellationToken);
        var root = document.Root!;
        var overrides = root.Elements(root.Name.Namespace + "Override")
            .Where(static item => item.Attribute("PartName") is not null)
            .ToDictionary(static item => (string)item.Attribute("PartName")!, static item => (string)item.Attribute("ContentType")!, StringComparer.OrdinalIgnoreCase);
        var defaults = root.Elements(root.Name.Namespace + "Default")
            .Where(static item => item.Attribute("Extension") is not null)
            .ToDictionary(static item => (string)item.Attribute("Extension")!, static item => (string)item.Attribute("ContentType")!, StringComparer.OrdinalIgnoreCase);
        return new(overrides, defaults);
    }

    /// <summary>Checks that the root relationships point at exactly one signature origin.</summary>
    /// <param name="entries">The package parts by name.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    /// <returns>The problem found, or null.</returns>
    private static async Task<string?> CheckOriginAsync(Dictionary<string, ZipArchiveEntry> entries, CancellationToken cancellationToken)
    {
        await using var stream = await entries["_rels/.rels"].OpenAsync(cancellationToken);
        var document = await XDocument.LoadAsync(stream, LoadOptions.None, cancellationToken);
        var origins = document.Root!.Elements().Count(static item => (string?)item.Attribute(nameof(Type)) == OriginType);
        return origins == 1 ? null : $"Expected one signature origin relationship, found {origins}.";
    }

    /// <summary>The content types a package declares.</summary>
    /// <param name="Overrides">The types of named parts.</param>
    /// <param name="Defaults">The types of extensions.</param>
    private sealed record VsixDeclaredTypes(Dictionary<string, string> Overrides, Dictionary<string, string> Defaults);
}
