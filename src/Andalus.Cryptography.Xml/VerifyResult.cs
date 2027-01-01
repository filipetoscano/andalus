using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Serialization;
using System.Xml;

namespace Andalus.Cryptography.Xml;


/// <summary />
public class VerifyResult
{
    /// <summary />
    public required bool HasSignatures { get; init; }

    /// <summary />
    public required bool IsValid { get; init; }

    /// <summary />
    public required List<VerifySignatureResult> Signatures { get; init; }
}


/// <summary />
public class VerifySignatureResult
{
    /// <summary />
    public required string? Id { get; init; }

    /// <summary />
    public required bool IsValid { get; init; }

    /// <summary />
    [JsonIgnore]
    public XmlElement SignatureElement { get; init; } = default!;

    /// <summary>
    /// Certificate whose key verified the signature, when it is valid: the
    /// certificate given to verify, or else the one from the signature's
    /// <c>ds:KeyInfo</c>. <c>null</c> when the signature is not valid, or was
    /// verified with a bare key from <c>ds:KeyInfo</c>.
    /// </summary>
    /// <remarks>
    /// A certificate from <c>ds:KeyInfo</c> was chosen by whoever made the
    /// signature: check it against a trusted certificate before relying on who
    /// signed.
    /// </remarks>
    [JsonIgnore]
    public X509Certificate2? Certificate { get; init; }

    /// <summary>
    /// Subject of <see cref="Certificate" />.
    /// </summary>
    public string? CertificateSubject => this.Certificate?.Subject;

    /// <summary>
    /// For an enveloping signature, when valid: a copy of the <c>ds:Object</c> it
    /// signs, without whatever its transforms leave out. Signed content must be read
    /// from this element only, not from the verified document.
    /// </summary>
    /// <remarks>
    /// <c>null</c> for other signatures, and when what the transforms leave is not
    /// well-formed. It is the canonical form of the element, in a document of its
    /// own, so comments are usually left out.
    /// </remarks>
    [JsonIgnore]
    public XmlElement? SignedObject { get; init; }

    /// <summary>
    /// For an enveloped or detached signature, when valid: a copy of the content it
    /// signs, without the signature itself and whatever else its transforms leave out.
    /// Signed content must be read from this document, not from the verified one.
    /// </summary>
    /// <remarks>
    /// <c>null</c> for other signatures, and when what the transforms leave is not
    /// a well-formed document. Each signature has its own, since each one may
    /// leave out different content. It is the canonical form of the document, so
    /// comments are usually left out.
    /// </remarks>
    [JsonIgnore]
    public XmlDocument? SignedDocument { get; init; }

    /// <summary>
    /// Why the signature is not valid, beyond a signature value or digest which
    /// does not match: a malformed signature (a missing element, invalid base64,
    /// an unknown algorithm, and so on), a document type declaration (DTD), an XPath
    /// transform which is not allowed,
    /// or XAdES properties which do not match it. <c>null</c> otherwise.
    /// </summary>
    public string? Error { get; init; }

    /// <summary>
    /// <c>URI</c> of the first reference: <c>""</c> when it has none, or there
    /// is no reference. See <see cref="References" /> to tell the two apart.
    /// </summary>
    public string RefUri => this.References.FirstOrDefault()?.Uri ?? "";

    /// <summary>
    /// Digest value of the first reference: <c>""</c> when it has none.
    /// </summary>
    public string DigestValue => this.References.FirstOrDefault()?.DigestValue ?? "";

    /// <summary>
    /// The references in <c>ds:SignedInfo</c>, as written in the signature.
    /// </summary>
    public IReadOnlyList<VerifyReferenceResult> References
    {
        get
        {
            var references = new List<VerifyReferenceResult>();
            var ns = XmlNs.CreateManager();

            foreach ( XmlElement reference in this.SignatureElement.SelectNodes( " ds:SignedInfo/ds:Reference ", ns )! )
            {
                references.Add( new VerifyReferenceResult()
                {
                    Uri = reference.GetAttributeNode( "URI" )?.Value,
                    DigestValue = reference.SelectSingleNode( " ds:DigestValue ", ns )?.InnerText ?? "",
                } );
            }

            return references;
        }
    }
}


/// <summary>
/// A reference in a signature's <c>ds:SignedInfo</c>.
/// </summary>
public class VerifyReferenceResult
{
    /// <summary>
    /// <c>URI</c> attribute: <c>null</c> when it is missing. Not the same as
    /// <c>""</c>, which is the whole document.
    /// </summary>
    public required string? Uri { get; init; }

    /// <summary>
    /// Base64 digest value: <c>""</c> when it is missing.
    /// </summary>
    public required string DigestValue { get; init; }
}
