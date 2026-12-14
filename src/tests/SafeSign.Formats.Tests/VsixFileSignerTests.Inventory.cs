// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.IO.Compression;
using System.Security.Cryptography;
using System.Xml.Linq;

namespace SafeSign.Formats.Tests;

/// <summary>Independently checks the complete VSIX manifest inventory and raw part digests.</summary>
public sealed partial class VsixFileSignerTests
{
    /// <summary>Checks Microsoft's VSIX profile separately from WindowsBase verification.</summary>
    /// <param name="archive">The signed package.</param>
    /// <returns>A task representing the asynchronous test.</returns>
    private static async Task VerifyInventoryAsync(ZipArchive archive)
    {
        XNamespace ds = "http://www.w3.org/2000/09/xmldsig#";
        var entry = archive.Entries.Single(static item => item.FullName.EndsWith(".psdsxs", StringComparison.Ordinal));
        await using var stream = await entry.OpenAsync();
        var xml = await XDocument.LoadAsync(stream, LoadOptions.None, CancellationToken.None);
        var manifest = xml.Descendants(ds + "Manifest").Single();
        var references = manifest.Elements(ds + "Reference").ToArray();
        var names = references.Select(static reference => ((string)reference.Attribute("URI")!).Split('?')[0].TrimStart('/')).ToArray();
        var expected = archive.Entries.Where(item => item.FullName != TypesName && item != entry && !item.FullName.EndsWith('/'))
            .Select(static item => item.FullName).ToArray();
        await Assert.That(names).IsEquivalentTo(expected);
        await Assert.That(names.Contains("package/services/digital-signature/origin.psdor", StringComparer.Ordinal)).IsTrue();
        await Assert.That(names.Contains("package/services/digital-signature/_rels/origin.psdor.rels", StringComparer.Ordinal)).IsTrue();
        await Assert.That(names.Contains("_rels/.rels", StringComparer.Ordinal)).IsTrue();
        foreach (var reference in references)
        {
            await Assert.That(reference.Element(ds + "Transforms")).IsNull();
            var partName = ((string)reference.Attribute("URI")!).Split('?')[0].TrimStart('/');
            var method = (string)reference.Element(ds + "DigestMethod")!.Attribute("Algorithm")!;
            var algorithm = method.Split('#')[^1] switch
            {
                "sha256" => HashAlgorithmName.SHA256,
                "sha384" => HashAlgorithmName.SHA384,
                _ => HashAlgorithmName.SHA512,
            };
            await using var part = await archive.GetEntry(partName)!.OpenAsync();
            var digest = await CryptographicOperations.HashDataAsync(algorithm, part, CancellationToken.None);
            await Assert.That(Convert.FromBase64String(reference.Element(ds + "DigestValue")!.Value)).IsEquivalentTo(digest);
        }

        var packageReference = xml.Root!.Element(ds + "SignedInfo")!.Elements(ds + "Reference").Single();
        var transform = packageReference.Element(ds + "Transforms")!.Elements(ds + "Transform").Single();
        await Assert.That((string?)transform.Attribute("Algorithm")).IsEqualTo("http://www.w3.org/TR/2001/REC-xml-c14n-20010315");
    }
}
