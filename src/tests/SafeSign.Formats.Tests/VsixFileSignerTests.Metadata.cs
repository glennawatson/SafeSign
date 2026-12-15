// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.IO.Compression;
using System.Text;
using System.Xml.Linq;
using SafeSign.Formats.Vsix;

namespace SafeSign.Formats.Tests;

/// <summary>Checks invalid package metadata and transactional refusal.</summary>
public sealed partial class VsixFileSignerTests
{
    /// <summary>The OPC default mapping element.</summary>
    private const string DefaultElementName = "Default";

    /// <summary>The extension attribute of a default mapping.</summary>
    private const string ExtensionAttributeName = "Extension";

    /// <summary>The OPC content type attribute.</summary>
    private const string ContentTypeAttributeName = "ContentType";

    /// <summary>Rejects invalid metadata without modifying either source or destination.</summary>
    /// <param name="scenario">The malformed metadata variant.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    [Arguments("manifest")]
    [Arguments("types")]
    [Arguments("invalid-types")]
    [Arguments("invalid-root")]
    [Arguments("origin")]
    [Arguments("missing-rel-type")]
    [Arguments("reserved-type")]
    [Arguments("wrong-root-type")]
    [Arguments("missing-content-type")]
    [Arguments("empty-content-type")]
    [Arguments("dtd")]
    [Arguments("relationships-dtd")]
    [Arguments("trailing-types")]
    public Task InvalidMetadata_IsUnchanged(string scenario) => VerifyMetadataRejectionAsync(scenario);

    /// <summary>Checks one malformed package variant and its transactional behavior.</summary>
    /// <param name="scenario">The metadata mutation.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    internal static async Task VerifyMetadataRejectionAsync(string scenario)
    {
        var folder = Directory.CreateTempSubdirectory("safesign-vsix-metadata-");
        try
        {
            using var provider = new TestFormatSigningProvider();
            var input = Path.Combine(folder.FullName, "sample.vsix");
            var output = Path.Combine(folder.FullName, "signed.vsix");
            await CreateUnsignedAsync(input, [], relationships: false);
            await using (var archive = await ZipFile.OpenAsync(input, ZipArchiveMode.Update))
            {
                await MutateMetadataAsync(archive, scenario);
            }

            var original = await File.ReadAllBytesAsync(input);
            await File.WriteAllBytesAsync(output, "destination"u8.ToArray());
            await Assert.That(async () => await new VsixFileSigner().SignAsync(new(input, output, provider.CreateSession()), CancellationToken.None)).ThrowsException();
            await Assert.That(await File.ReadAllBytesAsync(input)).IsEquivalentTo(original);
            await Assert.That(await File.ReadAllBytesAsync(output)).IsEquivalentTo("destination"u8.ToArray());
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>Mutates metadata or deletes mandatory package parts.</summary>
    /// <param name="archive">The unsigned archive.</param>
    /// <param name="scenario">The metadata mutation.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    private static async Task MutateMetadataAsync(ZipArchive archive, string scenario)
    {
        if (scenario is "manifest" or "types")
        {
            archive.GetEntry(scenario == "manifest" ? "extension.vsixmanifest" : TypesName)!.Delete();
            return;
        }

        if (scenario == "relationships-dtd")
        {
            var relationships = """
                <!DOCTYPE Relationships [<!ENTITY sample 'value'>]>
                <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>
                """u8.ToArray();
            await WriteEntryAsync(archive, "_rels/.rels", relationships);
            return;
        }

        await WriteMalformedContentTypesAsync(archive, scenario);
    }

    /// <summary>Replaces the content types part with the requested malformed fixture.</summary>
    /// <param name="archive">The unsigned archive.</param>
    /// <param name="scenario">The content types mutation.</param>
    /// <returns>A task representing the asynchronous operation.</returns>
    private static async Task WriteMalformedContentTypesAsync(ZipArchive archive, string scenario)
    {
        if (scenario is "invalid-root" or "origin" or "missing-rel-type")
        {
            var root = scenario == "invalid-root" ? "<Invalid/>" : """
                <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
                  <Relationship Id="origin" Type="digital-signature" Target="origin"/>
                </Relationships>
                """;
            if (scenario == "missing-rel-type")
            {
                root = root.Replace(" Type=\"digital-signature\"", string.Empty, StringComparison.Ordinal);
            }

            await WriteEntryAsync(archive, "_rels/.rels", Encoding.UTF8.GetBytes(root));
            return;
        }

        var types = new XElement(XName.Get("Types", "http://schemas.openxmlformats.org/package/2006/content-types"));
        types.Add(new XElement(types.Name.Namespace + DefaultElementName, new XAttribute(ExtensionAttributeName, "vsixmanifest"), new XAttribute(ContentTypeAttributeName, "text/xml")));
        AddMalformedType(types, scenario);
        var content = scenario switch
        {
            "invalid-types" => "<Invalid/>",
            "trailing-types" => $"{types.ToString(SaveOptions.DisableFormatting)}<extra/>",
            "dtd" => "<!DOCTYPE Types [<!ENTITY sample 'value'>]><Types/>",
            _ => types.ToString(SaveOptions.DisableFormatting),
        };
        archive.GetEntry(TypesName)!.Delete();
        await WriteEntryAsync(archive, TypesName, Encoding.UTF8.GetBytes(content));
    }

    /// <summary>Adds conflicting or incomplete content type metadata.</summary>
    /// <param name="types">The content types root.</param>
    /// <param name="scenario">The metadata mutation.</param>
    private static void AddMalformedType(XElement types, string scenario)
    {
        if (scenario is "reserved-type" or "wrong-root-type")
        {
            var part = scenario == "reserved-type" ? "/package/services/digital-signature/origin.psdor" : "/_rels/.rels";
            types.Add(new XElement(types.Name.Namespace + "Override", new XAttribute("PartName", part), new XAttribute(ContentTypeAttributeName, "invalid")));
        }

        if (scenario == "empty-content-type")
        {
            types.Add(new XElement(types.Name.Namespace + "Override", new XAttribute("PartName", "/extension.dll")));
        }

        if (scenario != "missing-content-type")
        {
            return;
        }

        var misleadingType = new XAttribute(ContentTypeAttributeName, "application/octet-stream");
        types.Add(new XElement(XName.Get(DefaultElementName, "urn:unrelated"), new XAttribute(ExtensionAttributeName, "dll"), misleadingType));
        types.Add(new XElement(types.Name.Namespace + "Unknown", new XAttribute(ExtensionAttributeName, "dll"), misleadingType));
        types.Add(new XElement(types.Name.Namespace + DefaultElementName, misleadingType));
    }
}
