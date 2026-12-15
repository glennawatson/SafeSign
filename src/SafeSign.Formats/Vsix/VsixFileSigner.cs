// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Buffers;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using SafeSign.Formats.Compat;
using SafeSign.Signing;
using SafeSign.Signing.Cms;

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
    private const string Ds = "http://www.w3.org/2000/09/xmldsig#";

    /// <summary>The Opc value.</summary>
    private const string Opc = "http://schemas.openxmlformats.org/package/2006/digital-signature";

    /// <summary>The Rel OPC value.</summary>
    private const string Rel = "http://schemas.openxmlformats.org/package/2006/relationships";

    /// <summary>The Types OPC value.</summary>
    private const string Types = "http://schemas.openxmlformats.org/package/2006/content-types";

    /// <summary>The package object bytes reserved for each part, enough for a typical reference.</summary>
    private const int ReferenceCapacity = 256;

    /// <summary>The largest content types or relationships document accepted, far above what a real package declares.</summary>
    private const int MaxMetadataCharacters = 16 * 1024 * 1024;

    /// <summary>
    /// The characters no part name may hold: controls and noncharacters cannot be written to XML, a backslash is not
    /// a separator, and '?' and '#' would end the part name inside a signature reference.
    /// </summary>
    private static readonly SearchValues<char> InvalidNameCharacters = SearchValues.Create(
        "\\?#\uFFFE\uFFFF\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000B\f\r\u000E\u000F"
        + "\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001A\u001B\u001C\u001D\u001E\u001F");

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

        var signaturePath = $"{SignatureDirectory}/{session.Certificate.Certificate.GetCertHashString()}.psdsxs";
        var contentTypes = await PreparePackageAsync(path, signaturePath, token).ConfigureAwait(false);
        var packageObject = await CreatePackageObjectAsync(path, contentTypes, session, digestUri, token).ConfigureAwait(false);
        var signedInfo = CreateSignedInfo(packageObject, session, digestUri, signatureUri);
        var signedInfoDigest = HashCanonicalFragment(signedInfo, session.DigestAlgorithm);
        var signature = await session.Provider.SignDigestAsync(new(signedInfoDigest, session.DigestAlgorithm), token).ConfigureAwait(false);
        if (!publicKey.VerifyHash(signedInfoDigest, signature, session.DigestAlgorithm, RSASignaturePadding.Pkcs1))
        {
            throw new CryptographicException("The VSIX provider signature does not match the signing certificate.");
        }

        var timestamp = await CreateTimestampAsync(signature, session, token).ConfigureAwait(false);
        await using var archive = await ZipFile.OpenAsync(path, ZipArchiveMode.Update, token);
        WriteXml(archive, signaturePath, writer =>
        {
            writer.WriteStartElement(nameof(Signature), Ds);
            WriteFragment(writer, signedInfo);
            writer.WriteElementString("SignatureValue", Ds, Convert.ToBase64String(signature));
            WriteKeyInfo(writer, session.Certificate);
            WriteFragment(writer, packageObject);
            if (timestamp is not null)
            {
                writer.WriteStartElement(nameof(Object), Ds);
                writer.WriteStartElement("TimeStamp", Opc);
                writer.WriteAttributeString("Id", "idSignatureTimestamp");
                writer.WriteElementString("EncodedTime", Opc, Convert.ToBase64String(timestamp));
                writer.WriteEndElement();
                writer.WriteEndElement();
            }

            writer.WriteEndElement();
        });
        token.ThrowIfCancellationRequested();
    }

    /// <summary>Checks the package and adds the metadata that the signature covers.</summary>
    /// <param name="path">The package.</param>
    /// <param name="signaturePath">The signature part name.</param>
    /// <param name="token">Cancels the open.</param>
    /// <returns>The declared content types.</returns>
    private static async ValueTask<VsixContentTypes> PreparePackageAsync(string path, string signaturePath, CancellationToken token)
    {
        // Existing parts are only read in read mode: update mode sizes a buffer from the length the archive declares.
        var metadata = await ReadMetadataAsync(path, signaturePath, token).ConfigureAwait(false);
        await using var archive = await ZipFile.OpenAsync(path, ZipArchiveMode.Update, token);
        ReplacePart(archive, metadata.ContentTypesPart);
        ReplacePart(archive, metadata.RelationshipsPart);
        WriteOriginParts(archive, signaturePath);
        return metadata.ContentTypes;
    }

    /// <summary>Validates the package and builds its updated metadata parts.</summary>
    /// <param name="path">The package.</param>
    /// <param name="signaturePath">The signature part name.</param>
    /// <param name="token">Cancels the open.</param>
    /// <returns>The content types and the updated parts.</returns>
    private static async ValueTask<PackageMetadata> ReadMetadataAsync(string path, string signaturePath, CancellationToken token)
    {
        await using var archive = await ZipFile.OpenReadAsync(path, token);
        ValidateArchive(archive);
        return PrepareMetadata(archive, signaturePath);
    }

    /// <summary>Writes a rebuilt metadata part in place of the old one.</summary>
    /// <param name="archive">The archive.</param>
    /// <param name="part">The rebuilt part.</param>
    private static void ReplacePart(ZipArchive archive, MetadataPart part)
    {
        archive.GetEntry(part.Name)?.Delete();
        using var output = archive.CreateEntry(part.Name).Open();
        output.Write(part.Content);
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

        WriteXml(archive, OriginRelationshipsPath, writer =>
        {
            writer.WriteStartElement(RelationshipsName, Rel);
            WriteRelationship(writer, "SafeSignSignature", "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/signature", $"/{signaturePath}");
            writer.WriteEndElement();
        });
    }

    /// <summary>Rejects ambiguous part names and existing package signatures.</summary>
    /// <param name="archive">The archive.</param>
    /// <exception cref="InvalidDataException">A part name is invalid or duplicated.</exception>
    /// <exception cref="NotSupportedException">The package is already signed.</exception>
    private static void ValidateArchive(ZipArchive archive)
    {
        HashSet<string> names = [with(archive.Entries.Count, StringComparer.OrdinalIgnoreCase)];
        foreach (var entry in archive.Entries)
        {
            if (!names.Add(entry.FullName) || entry.FullName.AsSpan().ContainsAny(InvalidNameCharacters) || entry.FullName.StartsWith('/')
                || HasTraversalSegment(entry.FullName))
            {
                throw new InvalidDataException("The VSIX contains duplicate or invalid OPC part names.");
            }

            if (ZipEntryCompat.IsEncrypted(entry))
            {
                throw new InvalidDataException($"The VSIX part '{entry.FullName}' is encrypted, which OPC does not allow.");
            }

            if (entry.FullName.StartsWith("package/services/digital-signature/", StringComparison.OrdinalIgnoreCase)
                || entry.FullName.StartsWith("_xmlsignatures/", StringComparison.OrdinalIgnoreCase))
            {
                throw new NotSupportedException("The VSIX already contains OPC signature parts.");
            }
        }
    }

    /// <summary>Streams updated OPC metadata and resolves content types.</summary>
    /// <param name="archive">The archive.</param>
    /// <param name="signaturePath">The signaturePath.</param>
    /// <returns>The operation result.</returns>
    /// <exception cref="InvalidDataException">The package metadata is invalid.</exception>
    /// <exception cref="NotSupportedException">The package already has a signature.</exception>
    private static PackageMetadata PrepareMetadata(ZipArchive archive, string signaturePath)
    {
        if (archive.GetEntry("extension.vsixmanifest") is null)
        {
            throw new InvalidDataException("The VSIX is missing extension.vsixmanifest.");
        }

        var types = new VsixContentTypes();
        var additions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [$"/{signaturePath}"] = SignatureContentType,
            [$"/{OriginPath}"] = OriginContentType,
            [$"/{RootRelationshipsPath}"] = RelationshipContentType,
            [$"/{OriginRelationshipsPath}"] = RelationshipContentType,
        };
        var contentTypesPart = RewriteMetadata(
            archive,
            ContentTypesPath,
            "Types",
            Types,
            reader => ReadContentType(reader, types, additions),
            writer =>
            {
                foreach (var item in additions)
                {
                    writer.WriteStartElement(OverrideName, Types);
                    writer.WriteAttributeString(PartNameAttribute, item.Key);
                    writer.WriteAttributeString(ContentTypeAttribute, item.Value);
                    writer.WriteEndElement();
                    _ = types.TryAddOverride(item.Key, item.Value);
                }
            },
            false);
        var relationshipsPart = RewriteMetadata(
            archive,
            RootRelationshipsPath,
            RelationshipsName,
            Rel,
            ValidateRootRelationship,
            static writer => WriteRelationship(
                writer,
                $"SafeSignOrigin{Guid.NewGuid():N}",
                "http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin",
                $"/{OriginPath}"),
            true);
        return new(types, contentTypesPart, relationshipsPart);
    }

    /// <summary>Records OPC part types and checks for conflicts with signature parts.</summary>
    /// <param name="reader">The current element.</param>
    /// <param name="types">The declared content types.</param>
    /// <param name="additions">The reserved signature overrides still to be added.</param>
    /// <exception cref="InvalidDataException">The content type is missing, repeated or conflicts with a required part.</exception>
    private static void ReadContentType(XmlReader reader, VsixContentTypes types, Dictionary<string, string> additions)
    {
        if (reader.NamespaceURI != Types || reader.LocalName is not (OverrideName or "Default"))
        {
            return;
        }

        var isOverride = reader.LocalName == OverrideName;
        var name = reader.GetAttribute(isOverride ? PartNameAttribute : "Extension");
        if (name is null)
        {
            return;
        }

        var type = reader.GetAttribute(ContentTypeAttribute) ?? throw new InvalidDataException($"The VSIX content type for '{name}' is missing.");
        if (!(isOverride ? types.TryAddOverride(name, type) : types.TryAddDefault(name, type)))
        {
            throw new InvalidDataException($"The VSIX declares the content type of '{name}' twice.");
        }

        if (isOverride)
        {
            ReconcileSignatureOverride(name, type, additions);
        }
    }

    /// <summary>Reuses only a matching root relationship content type.</summary>
    /// <param name="name">The declared part name.</param>
    /// <param name="type">The declared content type.</param>
    /// <param name="additions">The reserved signature overrides still to be added.</param>
    /// <exception cref="InvalidDataException">The content type conflicts with a required part.</exception>
    private static void ReconcileSignatureOverride(string name, string type, Dictionary<string, string> additions)
    {
        if (!additions.TryGetValue(name, out var expected))
        {
            return;
        }

        if (!string.Equals(name, $"/{RootRelationshipsPath}", StringComparison.OrdinalIgnoreCase) || type != expected)
        {
            throw new InvalidDataException($"The VSIX already defines signature content type '{name}'.");
        }

        _ = additions.Remove(name);
    }

    /// <summary>Rejects malformed root relationships and existing signature origins.</summary>
    /// <param name="reader">The current relationship element.</param>
    /// <exception cref="InvalidDataException">The relationship type is missing.</exception>
    /// <exception cref="NotSupportedException">The package already declares a signature origin.</exception>
    private static void ValidateRootRelationship(XmlReader reader)
    {
        var type = reader.GetAttribute(nameof(Type));
        if (string.IsNullOrWhiteSpace(type))
        {
            throw new InvalidDataException("An OPC root relationship is missing its Type.");
        }

        if (type.Contains("digital-signature", StringComparison.Ordinal))
        {
            throw new NotSupportedException("The VSIX already contains a signature origin relationship.");
        }
    }

    /// <summary>Copies metadata through a reader and writer, appending required entries.</summary>
    /// <param name="archive">The archive.</param>
    /// <param name="path">The path.</param>
    /// <param name="root">The root.</param>
    /// <param name="ns">The ns.</param>
    /// <param name="inspect">The inspect.</param>
    /// <param name="append">The append.</param>
    /// <param name="optional">The optional.</param>
    /// <returns>The updated part.</returns>
    /// <exception cref="InvalidDataException">The package metadata is invalid.</exception>
    private static MetadataPart RewriteMetadata(ZipArchive archive, string path, string root, string ns, Action<XmlReader> inspect, Action<XmlWriter> append, bool optional)
    {
        var existing = FindPart(archive, path);
        using var buffer = new MemoryStream();
        using (var writer = CreateWriter(buffer))
        {
            if (existing is not null)
            {
                try
                {
                    CopyMetadata(existing, writer, root, ns, inspect);
                }
                catch (XmlException exception)
                {
                    throw new InvalidDataException($"The VSIX part '{existing.FullName}' is not readable XML.", exception);
                }
            }
            else
            {
                if (!optional)
                {
                    throw new InvalidDataException("The VSIX is missing [Content_Types].xml.");
                }

                writer.WriteStartElement(root, ns);
            }

            append(writer);
            writer.WriteEndElement();
        }

        // An existing part keeps its own name, so a package never holds two parts that differ only in case.
        return new(existing?.FullName ?? path, buffer.ToArray());
    }

    /// <summary>Finds a package part by name without regard to case, as OPC compares part names.</summary>
    /// <param name="archive">The archive.</param>
    /// <param name="path">The part name.</param>
    /// <returns>The entry, or null when the package has no such part.</returns>
    private static ZipArchiveEntry? FindPart(ZipArchive archive, string path)
    {
        foreach (var entry in archive.Entries)
        {
            if (string.Equals(entry.FullName, path, StringComparison.OrdinalIgnoreCase))
            {
                return entry;
            }
        }

        return null;
    }

    /// <summary>Copies an existing metadata document, leaving its root element open.</summary>
    /// <param name="entry">The metadata part.</param>
    /// <param name="writer">The output writer.</param>
    /// <param name="root">The expected root name.</param>
    /// <param name="ns">The expected root namespace.</param>
    /// <param name="inspect">The metadata validator.</param>
    /// <exception cref="InvalidDataException">The root element is not the expected one.</exception>
    private static void CopyMetadata(ZipArchiveEntry entry, XmlWriter writer, string root, string ns, Action<XmlReader> inspect)
    {
        using var input = entry.Open();
        using var reader = XmlReader.Create(
            input,
            new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxMetadataCharacters });
        _ = reader.MoveToContent();
        if (reader.LocalName != root || reader.NamespaceURI != ns)
        {
            throw new InvalidDataException("Invalid OPC metadata document.");
        }

        writer.WriteStartElement(reader.Prefix, reader.LocalName, reader.NamespaceURI);
        writer.WriteAttributes(reader, false);
        CopyMetadataChildren(reader, writer, inspect);
    }

    /// <summary>Copies validated metadata children.</summary>
    /// <param name="reader">The input reader.</param>
    /// <param name="writer">The output writer.</param>
    /// <param name="inspect">The metadata validator.</param>
    private static void CopyMetadataChildren(XmlReader reader, XmlWriter writer, Action<XmlReader> inspect)
    {
        var empty = reader.IsEmptyElement;
        _ = reader.Read();
        if (!empty)
        {
            while (reader.NodeType != XmlNodeType.EndElement && !reader.EOF)
            {
                if (reader.NodeType == XmlNodeType.Element)
                {
                    inspect(reader);
                }

                writer.WriteNode(reader, false);
            }

            reader.ReadEndElement();
        }

        while (reader.Read())
        {
            // Reject malformed trailing XML.
        }
    }

    /// <summary>Writes the package object once while streaming raw part digests.</summary>
    /// <param name="path">The package.</param>
    /// <param name="contentTypes">The contentTypes.</param>
    /// <param name="session">The session.</param>
    /// <param name="digestUri">The digestUri.</param>
    /// <param name="token">The token.</param>
    /// <returns>The operation result.</returns>
    /// <exception cref="InvalidDataException">The package metadata is invalid.</exception>
    private static async ValueTask<byte[]> CreatePackageObjectAsync(string path, VsixContentTypes contentTypes, SigningSession session, string digestUri, CancellationToken token)
    {
        // Read mode streams each part; update mode would inflate every part into memory and hold it until the archive closes.
        await using var archive = await ZipFile.OpenReadAsync(path, token);
        var digest = new byte[DigestAlgorithms.Length(session.DigestAlgorithm)];
        await using var buffer = new MemoryStream((archive.Entries.Count + 1) * ReferenceCapacity);
        await using (var writer = XmlWriter.Create(buffer, new XmlWriterSettings { Async = true, Encoding = new UTF8Encoding(false), OmitXmlDeclaration = true }))
        {
            writer.WriteStartElement(nameof(Object), Ds);
            writer.WriteAttributeString("Id", "idPackageObject");
            writer.WriteStartElement("Manifest", Ds);
            foreach (var entry in archive.Entries)
            {
                token.ThrowIfCancellationRequested();
                if (string.Equals(entry.FullName, ContentTypesPath, StringComparison.OrdinalIgnoreCase) || entry.FullName.EndsWith('/'))
                {
                    continue;
                }

                var type = contentTypes.Resolve(entry.FullName)
                    ?? throw new InvalidDataException($"The VSIX part '{entry.FullName}' has no content type.");

                await using var stream = await entry.OpenAsync(token);
                _ = await CryptographicOperations.HashDataAsync(session.DigestAlgorithm, stream, digest, token).ConfigureAwait(false);
                WriteReference(writer, entry.FullName, type, digestUri, digest);
            }

            await writer.WriteEndElementAsync().ConfigureAwait(false);
            WriteSignatureTime(writer, session);
            await writer.WriteEndElementAsync().ConfigureAwait(false);
        }

        return buffer.ToArray();
    }

    /// <summary>Writes the reference to one part.</summary>
    /// <param name="writer">The package object writer.</param>
    /// <param name="name">The part name.</param>
    /// <param name="type">The content type.</param>
    /// <param name="digestUri">The digest method.</param>
    /// <param name="digest">The part digest.</param>
    private static void WriteReference(XmlWriter writer, string name, string type, string digestUri, byte[] digest)
    {
        writer.WriteStartElement(nameof(Reference), Ds);

        // Written in pieces so no string is built for the whole URI.
        writer.WriteStartAttribute("URI");
        writer.WriteString("/");
        writer.WriteString(name);
        writer.WriteString("?ContentType=");
        writer.WriteString(type);
        writer.WriteEndAttribute();
        WriteAlgorithm(writer, "DigestMethod", digestUri);
        writer.WriteStartElement("DigestValue", Ds);
        writer.WriteBase64(digest, 0, digest.Length);
        writer.WriteEndElement();
        writer.WriteEndElement();
    }

    /// <summary>Writes the signature time property inside the package object.</summary>
    /// <param name="writer">The signature XML writer.</param>
    /// <param name="session">The session.</param>
    private static void WriteSignatureTime(XmlWriter writer, SigningSession session)
    {
        writer.WriteStartElement("SignatureProperties", Ds);
        writer.WriteStartElement("SignatureProperty", Ds);
        writer.WriteAttributeString("Id", "idSignatureTime");
        writer.WriteAttributeString(TargetAttribute, string.Empty);
        writer.WriteStartElement("SignatureTime", Opc);
        writer.WriteElementString("Format", Opc, "YYYY-MM-DDThh:mm:ss.sTZD");
        writer.WriteElementString("Value", Opc, session.Time.GetUtcNow().ToString("yyyy-MM-ddTHH:mm:ss.fzzz", CultureInfo.InvariantCulture));
        writer.WriteEndElement();
        writer.WriteEndElement();
        writer.WriteEndElement();
    }

    /// <summary>Writes the XML signature algorithms and package object digest.</summary>
    /// <param name="packageObject">The packageObject.</param>
    /// <param name="session">The session.</param>
    /// <param name="digestUri">The digestUri.</param>
    /// <param name="signatureUri">The signatureUri.</param>
    /// <returns>The operation result.</returns>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    private static byte[] CreateSignedInfo(byte[] packageObject, SigningSession session, string digestUri, string signatureUri) => CreateFragment(writer =>
    {
        writer.WriteStartElement(nameof(SignedInfo), Ds);
        WriteAlgorithm(writer, "CanonicalizationMethod", SignedXml.XmlDsigC14NTransformUrl);
        WriteAlgorithm(writer, "SignatureMethod", signatureUri);
        writer.WriteStartElement(nameof(Reference), Ds);
        writer.WriteAttributeString("URI", "#idPackageObject");
        writer.WriteAttributeString(nameof(Type), $"{SignedXml.XmlDsigNamespaceUrl}Object");
        writer.WriteStartElement("Transforms", Ds);
        WriteAlgorithm(writer, nameof(Transform), SignedXml.XmlDsigC14NTransformUrl);
        writer.WriteEndElement();
        WriteAlgorithm(writer, "DigestMethod", digestUri);
        writer.WriteElementString("DigestValue", Ds, Convert.ToBase64String(HashCanonicalFragment(packageObject, session.DigestAlgorithm)));
        writer.WriteEndElement();
        writer.WriteEndElement();
    });

    /// <summary>Checks for noncanonical path segments.</summary>
    /// <param name="name">The ZIP part name.</param>
    /// <returns>Whether the part traverses a directory.</returns>
    private static bool HasTraversalSegment(string name)
    {
        var path = name.AsSpan();
        foreach (var segment in path.Split('/'))
        {
            if (path[segment] is "." or "..")
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Writes the certificate chain.</summary>
    /// <param name="writer">The writer.</param>
    /// <param name="certificate">The certificate.</param>
    private static void WriteKeyInfo(XmlWriter writer, SigningCertificate certificate)
    {
        writer.WriteStartElement(nameof(KeyInfo), Ds);
        writer.WriteStartElement("X509Data", Ds);
        writer.WriteElementString(nameof(X509Certificate), Ds, Convert.ToBase64String(certificate.Certificate.RawData));
        foreach (var issuer in certificate.Chain)
        {
            writer.WriteElementString(nameof(X509Certificate), Ds, Convert.ToBase64String(issuer.RawData));
        }

        writer.WriteEndElement();
        writer.WriteEndElement();
    }

    /// <summary>Writes an OPC relationship.</summary>
    /// <param name="writer">The writer.</param>
    /// <param name="id">The id.</param>
    /// <param name="type">The type.</param>
    /// <param name="target">The target.</param>
    private static void WriteRelationship(XmlWriter writer, string id, string type, string target)
    {
        writer.WriteStartElement(RelationshipName, Rel);
        writer.WriteAttributeString("Id", id);
        writer.WriteAttributeString(nameof(Type), type);
        writer.WriteAttributeString(TargetAttribute, target);
        writer.WriteEndElement();
    }

    /// <summary>Writes an XMLDSIG algorithm element.</summary>
    /// <param name="writer">The writer.</param>
    /// <param name="name">The name.</param>
    /// <param name="algorithm">The algorithm.</param>
    private static void WriteAlgorithm(XmlWriter writer, string name, string algorithm)
    {
        writer.WriteStartElement(name, Ds);
        writer.WriteAttributeString(AlgorithmAttribute, algorithm);
        writer.WriteEndElement();
    }

    /// <summary>Creates a compact UTF-8 XML writer.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The operation result.</returns>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    private static XmlWriter CreateWriter(Stream stream) => XmlWriter.Create(stream, new XmlWriterSettings { Encoding = new UTF8Encoding(false), OmitXmlDeclaration = true });

    /// <summary>Serializes a fragment for canonicalization.</summary>
    /// <param name="write">The write.</param>
    /// <returns>The operation result.</returns>
    private static byte[] CreateFragment(Action<XmlWriter> write)
    {
        using var buffer = new MemoryStream();
        using (var writer = CreateWriter(buffer))
        {
            write(writer);
        }

        return buffer.ToArray();
    }

    /// <summary>Copies a fragment this signer serialized into an XML writer without parsing it again.</summary>
    /// <param name="writer">The writer.</param>
    /// <param name="fragment">The UTF-8 fragment.</param>
    private static void WriteFragment(XmlWriter writer, byte[] fragment)
    {
        var characters = ArrayPool<char>.Shared.Rent(Encoding.UTF8.GetMaxCharCount(fragment.Length));
        try
        {
            writer.WriteRaw(characters, 0, Encoding.UTF8.GetChars(fragment, characters));
        }
        finally
        {
            ArrayPool<char>.Shared.Return(characters);
        }
    }

    /// <summary>Writes a package XML part.</summary>
    /// <param name="archive">The archive.</param>
    /// <param name="name">The name.</param>
    /// <param name="write">The write.</param>
    private static void WriteXml(ZipArchive archive, string name, Action<XmlWriter> write)
    {
        using var stream = archive.CreateEntry(name).Open();
        using var writer = CreateWriter(stream);
        write(writer);
    }

    /// <summary>Hashes the inclusive C14N stream of a serialized XML fragment.</summary>
    /// <param name="fragment">The fragment.</param>
    /// <param name="algorithm">The digest algorithm.</param>
    /// <returns>The canonical fragment digest.</returns>
    private static byte[] HashCanonicalFragment(byte[] fragment, HashAlgorithmName algorithm)
    {
        using var input = new MemoryStream(fragment, false);
        var transform = new XmlDsigC14NTransform();
        transform.LoadInput(input);
        using var output = (Stream)transform.GetOutput(typeof(Stream));
        return CryptographicOperations.HashData(algorithm, output);
    }

    /// <summary>A rebuilt metadata part.</summary>
    /// <param name="Name">The part name.</param>
    /// <param name="Content">The XML bytes.</param>
    private readonly record struct MetadataPart(string Name, byte[] Content);

    /// <summary>What a package declares and the metadata parts that signing changes.</summary>
    /// <param name="ContentTypes">The content types, including the signature parts.</param>
    /// <param name="ContentTypesPart">The updated content types.</param>
    /// <param name="RelationshipsPart">The updated root relationships.</param>
    private sealed record PackageMetadata(VsixContentTypes ContentTypes, MetadataPart ContentTypesPart, MetadataPart RelationshipsPart);
}
