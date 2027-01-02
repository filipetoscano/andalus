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
    /// Where an enveloped signature goes: by default, the first child of the document
    /// element. Can only add to the document, and is given only part of it: see
    /// <see cref="IEnvelopedSignaturePlacement.GetNeeds" />.
    /// </summary>
    public IEnvelopedSignaturePlacement? EnvelopedSignaturePlacement { get; set; }

    /// <summary>
    /// Content to leave out of the signature, which anyone can then change; after that
    /// of <see cref="EnvelopedSignaturePlacement" />. Whoever verifies must allow the same.
    /// </summary>
    /// <remarks>
    /// Only expressions such as <c>not( ancestor-or-self::p:E )</c>, where the element
    /// can have a condition on a child or descendant element, with <c>=</c> or <c>!=</c>:
    /// <c>p:E[ q:Child != 'value' ]</c> or <c>p:E[ .//q:Descendant != 'value' ]</c>.
    /// </remarks>
    public IReadOnlyList<XPathExclusion>? XPathExclusions { get; set; }

    /// <summary>
    /// Signing certificate: required for XAdES, and to add key info.
    /// </summary>
    public X509Certificate2? Certificate { get; set; }

    /// <summary />
    public KeyInfoPart AddKeyInfo { get; set; }
}
