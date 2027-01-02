using System.Security.Cryptography.X509Certificates;

namespace Andalus.Cryptography.Xml;

/// <summary>
/// Options for <see cref="StreamingXmlDigSig" />.
/// </summary>
public class StreamingXmlDigSigOptions
{
    /// <summary />
    public SignatureProfile Profile { get; set; } = SignatureProfile.XmlDigSig;

    /// <summary>
    /// Id of <c>xades:SignedProperties</c>, which no element of the document may
    /// have. When <c>null</c>, a new one for each signature.
    /// </summary>
    public string? PropertiesId { get; set; }

    /// <summary>
    /// Canonicalization of the document, and of <c>ds:SignedInfo</c>. Comments of the
    /// document are never signed, not even by those which keep them.
    /// </summary>
    public XmlCanonicalization Canonicalization { get; set; } = XmlCanonicalization.XmlDsigExcC14NTransform;

    /// <summary>
    /// Signing certificate: required for XAdES, and to add key info.
    /// </summary>
    public X509Certificate2? Certificate { get; set; }

    /// <summary />
    public KeyInfoPart AddKeyInfo { get; set; }
}
