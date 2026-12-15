// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Text;
using CsCheck;

namespace SafeSign.Formats.Tests.Fuzzing;

/// <summary>Fuzzes the package metadata with single faults and harmless oddities whose outcome is known.</summary>
public sealed class VsixDeclarationFuzzTests
{
    /// <summary>The namespace of package relationships.</summary>
    private const string RelationshipsNamespace = "http://schemas.openxmlformats.org/package/2006/relationships";

    /// <summary>One change to a valid package.</summary>
    private enum Change
    {
        /// <summary>Removes the extension manifest.</summary>
        NoManifest = 0,

        /// <summary>Removes the content types.</summary>
        NoContentTypes = 1,

        /// <summary>Gives the content types another root.</summary>
        WrongTypesRoot = 2,

        /// <summary>Puts the content types in another namespace.</summary>
        WrongTypesNamespace = 3,

        /// <summary>Gives the relationships another root.</summary>
        WrongRelationshipsRoot = 4,

        /// <summary>Declares an extension without a type.</summary>
        NoContentType = 5,

        /// <summary>Declares an extension twice.</summary>
        RepeatedDefault = 6,

        /// <summary>Declares a part twice.</summary>
        RepeatedOverride = 7,

        /// <summary>Declares a part that the signature needs.</summary>
        SignatureOverride = 8,

        /// <summary>Gives the root relationships another type.</summary>
        WrongRelationshipsType = 9,

        /// <summary>Adds a relationship without a type.</summary>
        UntypedRelationship = 10,

        /// <summary>Adds a signature origin relationship.</summary>
        OriginRelationship = 11,

        /// <summary>Adds a part of an existing signature.</summary>
        SignaturePart = 12,

        /// <summary>Adds a mapping without an extension, which declares nothing.</summary>
        UnnamedDefault = 13,

        /// <summary>Adds a mapping without a part name, which declares nothing.</summary>
        UnnamedOverride = 14,

        /// <summary>Adds elements from another namespace.</summary>
        ForeignElements = 15,
    }

    /// <summary>Refuses each fault with the error that names it, and ignores declarations that say nothing.</summary>
    /// <param name="cancellationToken">Cancels the test.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    [Test]
    public async Task MetadataChanges_HaveTheirExpectedOutcome(CancellationToken cancellationToken)
    {
        using var provider = new TestFormatSigningProvider();
        await Gen.Select(VsixFuzzPackages.Package, Gen.Enum<Change>(), Gen.Bool).SampleAsync(
            async (package, change, upper) =>
            {
                var unsigned = VsixFuzzPackages.Archive(Apply(package, change, upper));
                var attempt = await VsixFuzzSigning.RunAsync(unsigned, provider.CreateSession(), provider.Certificate, inPlace: true, cancellationToken);
                VsixFuzzSigning.Require(attempt, inPlace: true, VsixFuzzSigning.IsPackageError);
                var expected = Expected(change);
                if (attempt.Failure?.GetType() != expected)
                {
                    throw new InvalidOperationException($"{change} gave {attempt.Failure?.GetType().Name ?? "success"}.");
                }
            },
            iter: 500,
            threads: 1);
    }

    /// <summary>States the outcome of a change.</summary>
    /// <param name="change">The change.</param>
    /// <returns>The exception type, or null when the package must be signed.</returns>
    private static Type? Expected(Change change) => change switch
    {
        Change.UnnamedDefault or Change.UnnamedOverride or Change.ForeignElements => null,
        Change.OriginRelationship or Change.SignaturePart => typeof(NotSupportedException),
        _ => typeof(InvalidDataException),
    };

    /// <summary>Builds the changed package.</summary>
    /// <param name="package">The valid package.</param>
    /// <param name="change">The change.</param>
    /// <param name="upper">Whether to write names the change adds in upper case.</param>
    /// <returns>The parts.</returns>
    private static List<VsixFuzzPart> Apply(VsixFuzzPackage package, Change change, bool upper)
    {
        var types = ContentTypes(package, change, upper);
        var relationships = Relationships(package, change);
        var parts = new List<VsixFuzzPart>(package.Parts);
        if (change != Change.NoContentTypes)
        {
            parts.Add(new(VsixFuzzPackages.TypesName, Encoding.UTF8.GetBytes(types), false, false));
        }

        if (change != Change.NoManifest)
        {
            parts.Add(new("extension.vsixmanifest", "<PackageManifest/>"u8.ToArray(), false, false));
        }

        parts.Add(new(VsixFuzzPackages.RelationshipsName, Encoding.UTF8.GetBytes(relationships), false, false));
        if (change == Change.SignaturePart)
        {
            parts.Add(new(upper ? "_XMLSIGNATURES/old.xml" : "_xmlsignatures/old.xml", [1], false, false));
        }

        return parts;
    }

    /// <summary>Writes the content types with the change applied.</summary>
    /// <param name="package">The valid package.</param>
    /// <param name="change">The change.</param>
    /// <param name="upper">Whether to write added names in upper case.</param>
    /// <returns>The XML.</returns>
    private static string ContentTypes(VsixFuzzPackage package, Change change, bool upper)
    {
        var xml = VsixFuzzPackages.ContentTypes(package);
        var prefix = package.Prefixed ? "ct:" : string.Empty;
        var name = upper ? "/EXTRA.BIN" : "/extra.bin";
        return change switch
        {
            Change.WrongTypesRoot => xml.Replace($"{prefix}Types", $"{prefix}Kinds", StringComparison.Ordinal),
            Change.WrongTypesNamespace => xml.Replace("2006/content-types", "2006/other", StringComparison.Ordinal),
            _ => xml.Insert(xml.LastIndexOf("</", StringComparison.Ordinal), Declaration(change, prefix, name, upper)),
        };
    }

    /// <summary>Writes the element a change adds to the content types.</summary>
    /// <param name="change">The change.</param>
    /// <param name="prefix">The element prefix.</param>
    /// <param name="name">A part name the package does not use.</param>
    /// <param name="upper">Whether to write added names in upper case.</param>
    /// <returns>The element, or nothing for changes elsewhere.</returns>
    private static string Declaration(Change change, string prefix, string name, bool upper)
    {
        var signature = upper ? "/PACKAGE/SERVICES/DIGITAL-SIGNATURE/ORIGIN.PSDOR" : "/package/services/digital-signature/origin.psdor";
        return change switch
        {
            Change.NoContentType => $"<{prefix}Default Extension=\"extra\"/>",
            Change.RepeatedDefault => $"<{prefix}Default Extension=\"{(upper ? "VSIXMANIFEST" : "vsixmanifest")}\" ContentType=\"text/xml\"/>",
            Change.RepeatedOverride =>
                $"<{prefix}Override PartName=\"/extra.bin\" ContentType=\"a/b\"/><{prefix}Override PartName=\"{name}\" ContentType=\"a/b\"/>",
            Change.SignatureOverride => $"<{prefix}Override PartName=\"{signature}\" ContentType=\"a/b\"/>",
            Change.WrongRelationshipsType => $"<{prefix}Override PartName=\"/_rels/.rels\" ContentType=\"a/b\"/>",
            Change.UnnamedDefault => $"<{prefix}Default ContentType=\"a/b\"/>",
            Change.UnnamedOverride => $"<{prefix}Override ContentType=\"a/b\"/>",
            Change.ForeignElements => "<Default xmlns=\"urn:other\" Extension=\"vsixmanifest\"/><Other xmlns=\"urn:other\"/>",
            _ => string.Empty,
        };
    }

    /// <summary>Writes the root relationships with the change applied.</summary>
    /// <param name="package">The valid package.</param>
    /// <param name="change">The change.</param>
    /// <returns>The XML.</returns>
    private static string Relationships(VsixFuzzPackage package, Change change)
    {
        var xml = VsixFuzzPackages.Relationships(package);
        const string origin =
            "<Relationship Id=\"o\" Type=\"http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin\" Target=\"o\"/>";
        return change switch
        {
            Change.WrongRelationshipsRoot => $"<Other xmlns=\"{RelationshipsNamespace}\"/>",
            Change.UntypedRelationship => $"<Relationships xmlns=\"{RelationshipsNamespace}\"><Relationship Id=\"u\" Target=\"u\"/></Relationships>",
            Change.OriginRelationship => $"<Relationships xmlns=\"{RelationshipsNamespace}\">{origin}</Relationships>",
            _ => xml,
        };
    }
}
