// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.IO.Compression;
using System.Security;
using System.Text;
using CsCheck;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>Generates VSIX packages that are valid OPC packages but vary in every way the signer reads.</summary>
internal static class VsixFuzzPackages
{
    /// <summary>The content types item name.</summary>
    internal const string TypesName = "[Content_Types].xml";

    /// <summary>The root relationships part name.</summary>
    internal const string RelationshipsName = "_rels/.rels";

    /// <summary>The longest generated part content.</summary>
    private const int MaxContent = 600;

    /// <summary>The longest generated name segment.</summary>
    private const int MaxStem = 8;

    /// <summary>The most parts in one generated package.</summary>
    private const int MaxParts = 6;

    /// <summary>One payload part.</summary>
    private static readonly Gen<VsixFuzzPart> Part = Gen.Select(
        Gen.OneOf(string.Empty, "lib/", "a/b/", "Lib/"),
        Gen.String[Gen.Char["abcXYZ019_-%é漢"], 1, MaxStem],
        Gen.OneOf(string.Empty, ".dll", ".DLL", ".json", ".txt", ".pkgdef"),
        Gen.Byte.Array[0, MaxContent],
        Gen.Bool,
        Gen.Bool,
        static (folder, stem, extension, content, stored, overridden) => new VsixFuzzPart($"{folder}{stem}{extension}", content, stored, overridden));

    /// <summary>Gets the generator of complete packages.</summary>
    internal static Gen<VsixFuzzPackage> Package { get; } = Gen.Select(
        Part.Array[0, MaxParts],
        Gen.OneOf(string.Empty, RelationshipsName, "_RELS/.RELS"),
        Gen.Bool,
        Gen.Bool,
        Gen.Bool,
        Gen.Bool,
        static (parts, relationships, existing, rootOverride, prefixed, flipCase) => new VsixFuzzPackage(
            [.. parts.DistinctBy(static part => part.Name, StringComparer.OrdinalIgnoreCase)],
            relationships,
            existing,
            rootOverride,
            prefixed,
            flipCase));

    /// <summary>Writes the content types a package declares.</summary>
    /// <param name="package">The generated package.</param>
    /// <returns>The content types XML.</returns>
    internal static string ContentTypes(VsixFuzzPackage package)
    {
        var prefix = package.Prefixed ? "ct:" : string.Empty;
        var scope = package.Prefixed ? "xmlns:ct" : "xmlns";
        var xml = new StringBuilder("<?xml version=\"1.0\" encoding=\"utf-8\"?><!-- generated -->")
            .Append('<').Append(prefix).Append("Types ").Append(scope).Append("=\"http://schemas.openxmlformats.org/package/2006/content-types\">");
        AppendDefault(xml, prefix, "vsixmanifest", "text/xml");
        AppendDefault(xml, prefix, package.FlipCase ? "RELS" : "rels", "application/vnd.openxmlformats-package.relationships+xml");
        var extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "vsixmanifest", "rels" };
        foreach (var part in package.Parts)
        {
            AppendPart(xml, prefix, part, package.FlipCase, extensions);
        }

        if (package.RootOverride)
        {
            AppendOverride(xml, prefix, package.FlipCase ? "/_Rels/.Rels" : "/_rels/.rels", "application/vnd.openxmlformats-package.relationships+xml");
        }

        return xml.Append("</").Append(prefix).Append("Types>").ToString();
    }

    /// <summary>Writes the root relationships a package already has.</summary>
    /// <param name="package">The generated package.</param>
    /// <returns>The relationships XML.</returns>
    internal static string Relationships(VsixFuzzPackage package) =>
        package.ExistingRelationship
            ? """
              <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
                <Relationship Id="SafeSignSignature" Type="urn:safesign:test" Target="extension.vsixmanifest"/>
                <?generated instruction?>
                <Relationship Id="External" Type="urn:safesign:test" Target="https://example.test/" TargetMode="External"/>
              </Relationships>
              """
            : """<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>""";

    /// <summary>Builds the package archive.</summary>
    /// <param name="package">The generated package.</param>
    /// <returns>The archive bytes.</returns>
    internal static byte[] Build(VsixFuzzPackage package)
    {
        var entries = new List<VsixFuzzPart>
        {
            new(TypesName, Encoding.UTF8.GetBytes(ContentTypes(package)), false, false),
            new("extension.vsixmanifest", "<PackageManifest/>"u8.ToArray(), false, false),
        };
        if (package.RelationshipsPart.Length != 0)
        {
            entries.Add(new(package.RelationshipsPart, Encoding.UTF8.GetBytes(Relationships(package)), false, false));
        }

        entries.AddRange(package.Parts);
        return Archive(entries);
    }

    /// <summary>Writes parts into a ZIP archive.</summary>
    /// <param name="parts">The parts in order.</param>
    /// <returns>The archive bytes.</returns>
    internal static byte[] Archive(IEnumerable<VsixFuzzPart> parts)
    {
        using var buffer = new MemoryStream();
        using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var part in parts)
            {
                using var stream = archive.CreateEntry(part.Name, part.Stored ? CompressionLevel.NoCompression : CompressionLevel.Optimal).Open();
                stream.Write(part.Content);
            }
        }

        return buffer.ToArray();
    }

    /// <summary>Appends the mappings one part needs: an override, a default for its extension, or both.</summary>
    /// <param name="xml">The document being written.</param>
    /// <param name="prefix">The element prefix.</param>
    /// <param name="part">The part.</param>
    /// <param name="flipCase">Whether to declare the name in another case.</param>
    /// <param name="extensions">The extensions already declared.</param>
    private static void AppendPart(StringBuilder xml, string prefix, VsixFuzzPart part, bool flipCase, HashSet<string> extensions)
    {
        var extension = Path.GetExtension(part.Name).TrimStart('.');
        if (part.Overridden || extension.Length == 0)
        {
            var name = flipCase ? part.Name.ToUpperInvariant() : part.Name;
            AppendOverride(xml, prefix, $"/{name}", $"application/x-part; name={extensions.Count}");
        }

        if (extension.Length != 0 && extensions.Add(extension))
        {
            AppendDefault(xml, prefix, extension, $"application/x-{extension.ToUpperInvariant()}");
        }
    }

    /// <summary>Appends an extension mapping.</summary>
    /// <param name="xml">The document being written.</param>
    /// <param name="prefix">The element prefix.</param>
    /// <param name="extension">The extension.</param>
    /// <param name="type">The content type.</param>
    private static void AppendDefault(StringBuilder xml, string prefix, string extension, string type) =>
        xml.Append('<').Append(prefix).Append("Default Extension=\"").Append(SecurityElement.Escape(extension))
            .Append("\" ContentType=\"").Append(SecurityElement.Escape(type)).Append("\"/>");

    /// <summary>Appends a part mapping.</summary>
    /// <param name="xml">The document being written.</param>
    /// <param name="prefix">The element prefix.</param>
    /// <param name="name">The part name.</param>
    /// <param name="type">The content type.</param>
    private static void AppendOverride(StringBuilder xml, string prefix, string name, string type) =>
        xml.Append('<').Append(prefix).Append("Override PartName=\"").Append(SecurityElement.Escape(name))
            .Append("\" ContentType=\"").Append(SecurityElement.Escape(type)).Append("\"/>");
}
