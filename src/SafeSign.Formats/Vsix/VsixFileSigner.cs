// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using System.Xml.Linq;
using SafeSign.Signing;

namespace SafeSign.Formats.Vsix;

/// <summary>Signs Visual Studio extension packages using OPC XML digital signatures.</summary>
[System.Diagnostics.DebuggerDisplay("VsixFileSigner: {Name}")]
public sealed partial class VsixFileSigner : IFileFormatSigner
{
    /// <summary>The TargetAttribute OPC value.</summary>
    private const string TargetAttribute = "Target";

    /// <summary>The ContentTypesPath OPC value.</summary>
    private const string ContentTypesPath = "[Content_Types].xml";

    /// <summary>The PartNameAttribute OPC value.</summary>
    private const string PartNameAttribute = "PartName";

    /// <summary>The ContentTypeAttribute OPC value.</summary>
    private const string ContentTypeAttribute = "ContentType";

    /// <summary>The RelationshipsName OPC value.</summary>
    private const string RelationshipsName = "Relationships";

    /// <summary>The RelationshipName OPC value.</summary>
    private const string RelationshipName = "Relationship";

    /// <summary>The AlgorithmAttribute OPC value.</summary>
    private const string AlgorithmAttribute = "Algorithm";

    /// <summary>The RootRelationshipsPath OPC value.</summary>
    private const string RootRelationshipsPath = "_rels/.rels";

    /// <summary>The OverrideName OPC value.</summary>
    private const string OverrideName = "Override";

    /// <summary>The signature part directory.</summary>
    private const string SignatureDirectory = "package/services/digital-signature/xml-signature";

    /// <summary>The OriginPath OPC value.</summary>
    private const string OriginPath = "package/services/digital-signature/origin.psdor";

    /// <summary>The OriginRelationshipsPath OPC value.</summary>
    private const string OriginRelationshipsPath = "package/services/digital-signature/_rels/origin.psdor.rels";

    /// <summary>The SignatureContentType OPC value.</summary>
    private const string SignatureContentType = "application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml";

    /// <summary>The OriginContentType OPC value.</summary>
    private const string OriginContentType = "application/vnd.openxmlformats-package.digital-signature-origin";

    /// <summary>The RelationshipContentType OPC value.</summary>
    private const string RelationshipContentType = "application/vnd.openxmlformats-package.relationships+xml";

    /// <summary>The Ds OPC value.</summary>
    private static readonly XNamespace Ds = "http://www.w3.org/2000/09/xmldsig#";

    /// <summary>The Opc value.</summary>
    private static readonly XNamespace Opc = "http://schemas.openxmlformats.org/package/2006/digital-signature";

    /// <summary>The Rel OPC value.</summary>
    private static readonly XNamespace Rel = "http://schemas.openxmlformats.org/package/2006/relationships";

    /// <summary>The Types OPC value.</summary>
    private static readonly XNamespace Types = "http://schemas.openxmlformats.org/package/2006/content-types";

    /// <inheritdoc/>
    public string Name => "VSIX";

    /// <inheritdoc/>
    public bool CanSign(FileProbe probe) => probe.Extension.Equals(".vsix", StringComparison.OrdinalIgnoreCase)
        && probe.Header.Span.StartsWith("PK\u0003\u0004"u8);

    /// <inheritdoc/>
    public ValueTask SignAsync(FileSignRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        return SignedFileOutput.WriteAsync(
            request.InputPath,
            request.OutputPath,
            (path, token) => SignPathAsync(path, request.Session, token),
            cancellationToken);
    }

    /// <summary>Signs a temporary VSIX archive before transactional publication.</summary>
    /// <param name="path">The path.</param>
    /// <param name="session">The session.</param>
    /// <param name="token">The token.</param>
    /// <returns>The operation result.</returns>
    /// <exception cref="NotSupportedException">Thrown when <c>session.Certificate.Certificate.GetRSAPublicKey()</c> is <see langword="null"/>.</exception>
    /// <exception cref="CryptographicException">The provider signature does not match the certificate.</exception>
    private static async ValueTask SignPathAsync(string path, SigningSession session, CancellationToken token)
    {
        using var publicKey = session.Certificate.Certificate.GetRSAPublicKey() ?? throw new NotSupportedException("VSIX signatures require an RSA signing certificate.");

        var (digestUri, signatureUri) = session.DigestAlgorithm.Name switch
        {
            "SHA256" => ("http://www.w3.org/2001/04/xmlenc#sha256", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"),
            "SHA384" => ("http://www.w3.org/2001/04/xmldsig-more#sha384", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"),
            "SHA512" => ("http://www.w3.org/2001/04/xmlenc#sha512", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"),
            _ => throw new NotSupportedException("VSIX signatures require SHA256, SHA384, or SHA512."),
        };

        await using var archive = await ZipFile.OpenAsync(path, ZipArchiveMode.Update, token);
        ValidateArchive(archive);

        var signaturePath = $"{SignatureDirectory}/{session.Certificate.Certificate.GetCertHashString()}.psdsxs";
        var contentTypes = PrepareArchive(archive, signaturePath);
        WriteOriginParts(archive, signaturePath);

        var manifest = await CreateManifestAsync(archive, contentTypes.Root!, session, digestUri, token).ConfigureAwait(false);

        var packageObject = CreatePackageObject(manifest, session);

        var signedInfo = CreateSignedInfo(packageObject, session, digestUri, signatureUri);

        var signedInfoDigest = CryptographicOperations.HashData(session.DigestAlgorithm, Canonicalize(signedInfo));
        var signature = await session.Provider.SignDigestAsync(new(signedInfoDigest, session.DigestAlgorithm), token).ConfigureAwait(false);
        if (!publicKey.VerifyHash(signedInfoDigest, signature, session.DigestAlgorithm, RSASignaturePadding.Pkcs1))
        {
            throw new CryptographicException("The VSIX provider signature does not match the signing certificate.");
        }

        var xml = new XDocument(new XElement(
            Ds + "Signature",
            signedInfo,
            new XElement(Ds + "SignatureValue", Convert.ToBase64String(signature)),
            CreateKeyInfo(session.Certificate),
            packageObject));
        await AddTimestampAsync(xml.Root!, session, token).ConfigureAwait(false);
        WriteXml(archive, signaturePath, xml);
        token.ThrowIfCancellationRequested();
    }

    /// <summary>Creates signature origin parts before package hashing.</summary>
    /// <param name="archive">The VSIX archive.</param>
    /// <param name="signaturePath">The signature part name.</param>
    private static void WriteOriginParts(ZipArchive archive, string signaturePath)
    {
        using (archive.CreateEntry(OriginPath).Open())
        {
            // The OPC signature origin is an empty part.
        }

        WriteXml(archive, OriginRelationshipsPath, new(new XElement(
            Rel + RelationshipsName,
            new XElement(
                Rel + RelationshipName,
                new XAttribute("Id", "SafeSignSignature"),
                new XAttribute(nameof(Type), "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/signature"),
                new XAttribute(TargetAttribute, $"/{signaturePath}")))));
    }

    /// <summary>Rejects ambiguous part names and existing package signatures.</summary>
    /// <param name="archive">The archive.</param>
    /// <exception cref="InvalidDataException">A part name is invalid or duplicated.</exception>
    /// <exception cref="NotSupportedException">The package is already signed.</exception>
    private static void ValidateArchive(ZipArchive archive)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in archive.Entries)
        {
            if (!names.Add(entry.FullName) || entry.FullName.Contains('\\') || entry.FullName.StartsWith('/')
                || HasTraversalSegment(entry.FullName))
            {
                throw new InvalidDataException("The VSIX contains duplicate or invalid OPC part names.");
            }

            if (entry.FullName.StartsWith("package/services/digital-signature/", StringComparison.OrdinalIgnoreCase)
                || entry.FullName.StartsWith("_xmlsignatures/", StringComparison.OrdinalIgnoreCase))
            {
                throw new NotSupportedException("The VSIX already contains OPC signature parts.");
            }
        }
    }

    /// <summary>Adds the signature origin relationship and required content types.</summary>
    /// <param name="archive">The archive.</param>
    /// <param name="signaturePath">The signature part name.</param>
    /// <returns>The operation result.</returns>
    /// <exception cref="InvalidDataException">The package relationships are malformed.</exception>
    /// <exception cref="NotSupportedException">The package already specifies a signature relationship.</exception>
    private static XDocument PrepareArchive(ZipArchive archive, string signaturePath)
    {
        var contentTypes = ReadContentTypes(archive);

        var rootRels = archive.GetEntry(RootRelationshipsPath) is { } rootEntry
            ? ReadXml(rootEntry)
            : new XDocument(new XElement(Rel + RelationshipsName));
        if (rootRels.Root!.Name != Rel + RelationshipsName)
        {
            throw new InvalidDataException("Invalid OPC root relationships document.");
        }

        foreach (var relationship in rootRels.Root.Elements())
        {
            var type = (string?)relationship.Attribute(nameof(Type));
            if (string.IsNullOrWhiteSpace(type))
            {
                throw new InvalidDataException("An OPC root relationship is missing its Type.");
            }

            if (type.Contains("digital-signature", StringComparison.Ordinal))
            {
                throw new NotSupportedException("The VSIX already contains a signature origin relationship.");
            }
        }

        var originId = $"SafeSignOrigin{Guid.NewGuid():N}";
        rootRels.Root.Add(new XElement(
            Rel + RelationshipName,
            new XAttribute("Id", originId),
            new XAttribute(nameof(Type), "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin"),
            new XAttribute(TargetAttribute, $"/{OriginPath}")));
        WriteXml(archive, RootRelationshipsPath, rootRels);
        AddContentType(contentTypes.Root!, $"/{signaturePath}", SignatureContentType);
        AddContentType(contentTypes.Root!, $"/{OriginPath}", OriginContentType);
        AddContentType(contentTypes.Root!, "/_rels/.rels", RelationshipContentType);
        AddContentType(contentTypes.Root!, $"/{OriginRelationshipsPath}", RelationshipContentType);
        WriteXml(archive, ContentTypesPath, contentTypes);

        return contentTypes;
    }

    /// <summary>Hashes every part, including signature origin metadata, using the Visual Studio VSIX profile.</summary>
    /// <param name="archive">The archive.</param>
    /// <param name="contentTypes">The contentTypes.</param>
    /// <param name="session">The session.</param>
    /// <param name="digestUri">The digestUri.</param>
    /// <param name="token">The token.</param>
    /// <returns>The operation result.</returns>
    private static async ValueTask<XElement> CreateManifestAsync(ZipArchive archive, XElement contentTypes, SigningSession session, string digestUri, CancellationToken token)
    {
        var manifest = new XElement(Ds + "Manifest");
        foreach (var entry in archive.Entries)
        {
            token.ThrowIfCancellationRequested();
            if (entry.FullName == ContentTypesPath || entry.FullName.EndsWith('/'))
            {
                continue;
            }

            var type = GetContentType(contentTypes, entry.FullName);
            var reference = new XElement(Ds + "Reference", new XAttribute("URI", $"/{entry.FullName}?ContentType={type}"));
            await using var stream = await entry.OpenAsync(token);
            var digest = await CryptographicOperations.HashDataAsync(session.DigestAlgorithm, stream, token).ConfigureAwait(false);

            reference.Add(
                new XElement(Ds + "DigestMethod", new XAttribute(AlgorithmAttribute, digestUri)),
                new XElement(Ds + "DigestValue", Convert.ToBase64String(digest)));
            manifest.Add(reference);
        }

        return manifest;
    }

    /// <summary>Loads and validates the package content types.</summary>
    /// <param name="archive">The VSIX archive.</param>
    /// <returns>The content types document.</returns>
    /// <exception cref="InvalidDataException">Required VSIX metadata is absent.</exception>
    private static XDocument ReadContentTypes(ZipArchive archive)
    {
        if (archive.GetEntry("extension.vsixmanifest") is null)
        {
            throw new InvalidDataException("The VSIX is missing extension.vsixmanifest.");
        }

        var contentTypes = ReadXml(archive.GetEntry(ContentTypesPath)
            ?? throw new InvalidDataException("The VSIX is missing [Content_Types].xml."));
        if (contentTypes.Root!.Name != Types + "Types")
        {
            throw new InvalidDataException("Invalid OPC content types document.");
        }

        return contentTypes;
    }

    /// <summary>Builds the signed OPC manifest and signing-time object.</summary>
    /// <param name="manifest">The manifest.</param>
    /// <param name="session">The session.</param>
    /// <returns>The operation result.</returns>
    private static XElement CreatePackageObject(XElement manifest, SigningSession session) => new(
            Ds + "Object",
            new XAttribute("Id", "idPackageObject"),
            manifest,
            new XElement(Ds + "SignatureProperties", new XElement(
                Ds + "SignatureProperty",
                new XAttribute("Id", "idSignatureTime"),
                new XAttribute(TargetAttribute, string.Empty),
                new XElement(
                    Opc + "SignatureTime",
                    new XElement(Opc + "Format", "YYYY-MM-DDThh:mm:ss.sTZD"),
                    new XElement(Opc + "Value", session.Time.GetUtcNow().ToString("yyyy-MM-ddTHH:mm:ss.fzzz", CultureInfo.InvariantCulture))))));

    /// <summary>References the OPC object and selects XMLDSIG algorithms.</summary>
    /// <param name="packageObject">The packageObject.</param>
    /// <param name="session">The session.</param>
    /// <param name="digestUri">The digestUri.</param>
    /// <param name="signatureUri">The signatureUri.</param>
    /// <returns>The operation result.</returns>
    private static XElement CreateSignedInfo(XElement packageObject, SigningSession session, string digestUri, string signatureUri) => new(
            Ds + "SignedInfo",
            new XElement(Ds + "CanonicalizationMethod", new XAttribute(AlgorithmAttribute, SignedXml.XmlDsigC14NTransformUrl)),
            new XElement(Ds + "SignatureMethod", new XAttribute(AlgorithmAttribute, signatureUri)),
            new XElement(
                Ds + "Reference",
                new XAttribute("URI", "#idPackageObject"),
                new XAttribute(nameof(Type), $"{SignedXml.XmlDsigNamespaceUrl}Object"),
                new XElement(Ds + "Transforms", new XElement(Ds + "Transform", new XAttribute(AlgorithmAttribute, SignedXml.XmlDsigC14NTransformUrl))),
                new XElement(Ds + "DigestMethod", new XAttribute(AlgorithmAttribute, digestUri)),
                new XElement(Ds + "DigestValue", Convert.ToBase64String(CryptographicOperations.HashData(session.DigestAlgorithm, Canonicalize(packageObject))))));

    /// <summary>Adds a signature content type without replacing existing metadata.</summary>
    /// <param name="types">The types.</param>
    /// <param name="name">The name.</param>
    /// <param name="contentType">The contentType.</param>
    /// <exception cref="InvalidDataException">Thrown when <c>(string?)item.Attribute(PartNameAttribute) == name</c>.</exception>
    private static void AddContentType(XElement types, string name, string contentType)
    {
        foreach (var item in types.Elements(Types + OverrideName))
        {
            if ((string?)item.Attribute(PartNameAttribute) != name)
            {
                continue;
            }

            if (name == $"/{RootRelationshipsPath}" && (string?)item.Attribute(ContentTypeAttribute) == contentType)
            {
                return;
            }

            throw new InvalidDataException($"The VSIX already defines signature content type '{name}'.");
        }

        types.Add(new XElement(Types + OverrideName, new XAttribute(PartNameAttribute, name), new XAttribute(ContentTypeAttribute, contentType)));
    }

    /// <summary>Resolves an OPC part content type from overrides and defaults.</summary>
    /// <param name="types">The types.</param>
    /// <param name="name">The name.</param>
    /// <returns>The operation result.</returns>
    /// <exception cref="InvalidDataException">Thrown when <c>(string?)item.Attribute(ContentTypeAttribute)</c> is <see langword="null"/>.</exception>
    private static string GetContentType(XElement types, string name)
    {
        string? defaultType = null;
        foreach (var item in types.Elements())
        {
            if (item.Name == Types + OverrideName && (string?)item.Attribute(PartNameAttribute) == $"/{name}")
            {
                return (string?)item.Attribute(ContentTypeAttribute) ?? throw new InvalidDataException("A content type is empty.");
            }

            if (item.Name == Types + "Default" && string.Equals((string?)item.Attribute("Extension"), Path.GetExtension(name).TrimStart('.'), StringComparison.OrdinalIgnoreCase))
            {
                defaultType = (string?)item.Attribute(ContentTypeAttribute);
            }
        }

        return defaultType ?? throw new InvalidDataException($"The VSIX part '{name}' has no content type.");
    }

    /// <summary>Checks for noncanonical path segments.</summary>
    /// <param name="name">The ZIP part name.</param>
    /// <returns>Whether the part traverses a directory.</returns>
    private static bool HasTraversalSegment(string name)
    {
        foreach (var segment in name.Split('/'))
        {
            if (segment is "." or "..")
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Embeds the signing certificate and available issuer chain.</summary>
    /// <param name="certificate">The provider certificate.</param>
    /// <returns>The XMLDSIG key information.</returns>
    private static XElement CreateKeyInfo(SigningCertificate certificate)
    {
        var data = new XElement(Ds + "X509Data", new XElement(Ds + "X509Certificate", Convert.ToBase64String(certificate.Certificate.RawData)));
        foreach (var issuer in certificate.Chain)
        {
            data.Add(new XElement(Ds + "X509Certificate", Convert.ToBase64String(issuer.RawData)));
        }

        return new(Ds + "KeyInfo", data);
    }

    /// <summary>Reads XML while prohibiting DTDs and external resolution.</summary>
    /// <param name="entry">The entry.</param>
    /// <returns>The operation result.</returns>
    private static XDocument ReadXml(ZipArchiveEntry entry)
    {
        using var stream = entry.Open();
        using var reader = XmlReader.Create(stream, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
        return XDocument.Load(reader, LoadOptions.PreserveWhitespace);
    }

    /// <summary>Writes a UTF-8 XML package part.</summary>
    /// <param name="archive">The archive.</param>
    /// <param name="name">The name.</param>
    /// <param name="document">The document.</param>
    private static void WriteXml(ZipArchive archive, string name, XDocument document)
    {
        archive.GetEntry(name)?.Delete();
        using var stream = archive.CreateEntry(name).Open();
        using var writer = XmlWriter.Create(stream, new XmlWriterSettings { Encoding = new System.Text.UTF8Encoding(false), Indent = false });
        document.Save(writer);
    }

    /// <summary>Canonicalizes an XML element using inclusive XML C14N.</summary>
    /// <param name="element">The element.</param>
    /// <returns>The operation result.</returns>
    private static byte[] Canonicalize(XElement element)
    {
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using var reader = element.CreateReader();
        document.Load(reader);
        var transform = new XmlDsigC14NTransform();
        transform.LoadInput(document);
        using var output = (Stream)transform.GetOutput(typeof(Stream));
        using var buffer = new MemoryStream();
        output.CopyTo(buffer);
        return buffer.ToArray();
    }
}
