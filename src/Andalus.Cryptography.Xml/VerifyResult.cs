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
    /// For an enveloping signature, when valid: the <c>ds:Object</c> it signs.
    /// Signed content must be read from this element only.
    /// </summary>
    [JsonIgnore]
    public XmlElement? SignedObject { get; init; }

    /// <summary />
    public string RefUri
    {
        get
        {
            return this.SignatureElement
                .SelectSingleNode( " ds:SignedInfo/ds:Reference/@URI ", XmlNs.Manager )!.Value ?? "";
        }
    }

    /// <summary />
    public string DigestValue
    {
        get
        {
            return this.SignatureElement
                .SelectSingleNode( " ds:SignedInfo/ds:Reference/ds:DigestValue ", XmlNs.Manager )!.InnerText;
        }
    }
}
