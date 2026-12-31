namespace Andalus.Cryptography.Xml;

/// <summary />
public enum SignatureProfile
{
    /// <summary>
    /// XML-DSig, without qualifying properties.
    /// </summary>
    XmlDigSig,

    /// <summary>
    /// XAdES, ETSI TS 101 903 V1.3.2: <c>xades:SigningCertificate</c>.
    /// </summary>
    XadesTs101_903,

    /// <summary>
    /// XAdES, ETSI EN 319 132-1: <c>xades:SigningCertificateV2</c>.
    /// </summary>
    XadesEn319_132,
}
