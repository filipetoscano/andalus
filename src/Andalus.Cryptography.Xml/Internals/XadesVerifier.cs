using System.Formats.Asn1;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Checks the XAdES qualifying properties of a signature whose value and
/// references have already been verified.
/// </summary>
/// <remarks>
/// The signing certificate property binds the certificate into the signed
/// data. Without this check, any certificate holding the same public key
/// (such as one substituted in the unsigned <c>ds:KeyInfo</c>) would be
/// reported as the signer.
/// </remarks>
internal static class XadesVerifier
{
    /// <summary>
    /// Reference type of <c>xades:SignedProperties</c>.
    /// </summary>
    internal const string SignedPropertiesType = "http://uri.etsi.org/01903#SignedProperties";


    /// <summary>
    /// Why the XAdES properties of the signature are not valid: <c>null</c>
    /// when they are valid, or when the signature has none.
    /// </summary>
    /// <param name="signedXml">Signature, already verified.</param>
    /// <param name="document">Document which the signature's references resolve against.</param>
    /// <param name="signatureElement">Signature element.</param>
    /// <param name="signer">Certificate which verified the signature, if known.</param>
    internal static string? Check( SignedXml signedXml, XmlDocument document, XmlElement signatureElement, X509Certificate2? signer )
    {
        var properties = new List<XmlElement>();

        foreach ( var obj in Children( signatureElement, "Object", XmlNs.DigSig ) )
            properties.AddRange( Children( obj, "QualifyingProperties", XmlNs.Xades132 ) );

        if ( properties.Count == 0 )
        {
            // Stripping the properties must not turn a XAdES signature into a plain one
            foreach ( Reference reference in signedXml.SignedInfo!.References )
            {
                if ( reference.Type == SignedPropertiesType )
                    return "The signature references xades:SignedProperties, but has no xades:QualifyingProperties.";
            }

            return null;
        }

        if ( properties.Count > 1 )
            return "The signature has more than one xades:QualifyingProperties.";


        /*
         * The properties must be those of this signature, and be signed by it:
         * unsigned properties could say anything.
         */
        var qualifying = properties[ 0 ];
        var signatureId = signatureElement.GetAttribute( "Id" );

        if ( signatureId.Length == 0 || qualifying.GetAttribute( "Target" ) != "#" + signatureId )
            return "xades:QualifyingProperties does not target this signature.";

        if ( Single( qualifying, "SignedProperties", XmlNs.Xades132 ) is not { } signedProperties )
            return "xades:QualifyingProperties must have exactly one xades:SignedProperties.";

        if ( IsSigned( signedXml, document, signedProperties ) == false )
            return "xades:SignedProperties is not signed by the signature.";

        if ( Single( signedProperties, "SignedSignatureProperties", XmlNs.Xades132 ) is not { } signatureProperties )
            return "xades:SignedProperties must have exactly one xades:SignedSignatureProperties.";


        /*
         * The signing certificate: both properties are in the 1.3.2 namespace,
         * as the ETSI schema defines them.
         */
        var signingCertificates = Children( signatureProperties, "SigningCertificate", XmlNs.Xades132 )
            .Concat( Children( signatureProperties, "SigningCertificateV2", XmlNs.Xades132 ) )
            .ToList();

        if ( signingCertificates.Count == 0 )
            return "xades:SignedSignatureProperties has no xades:SigningCertificate or xades:SigningCertificateV2.";

        if ( signingCertificates.Count > 1 )
            return "xades:SignedSignatureProperties has more than one signing certificate property.";

        if ( signer == null )
            return "No certificate to check xades:SigningCertificate against: the key info has no certificate with the signing key.";

        return CheckSigningCertificate( signingCertificates[ 0 ], signer );
    }


    /// <summary>
    /// Whether a reference of the signature resolves to <paramref name="signedProperties" />,
    /// so that its digest was checked.
    /// </summary>
    private static bool IsSigned( SignedXml signedXml, XmlDocument document, XmlElement signedProperties )
    {
        var id = signedProperties.GetAttribute( "Id" );

        if ( id.Length == 0 )
            return false;

        foreach ( Reference reference in signedXml.SignedInfo!.References )
        {
            // The id could resolve to another element, such as one in the document of a detached signature
            if ( reference.Uri == "#" + id )
                return ReferenceEquals( signedXml.GetIdElement( document, id ), signedProperties );
        }

        return false;
    }


    /// <summary>
    /// The signing certificate property must identify <paramref name="signer" />,
    /// by its digest.
    /// </summary>
    private static string? CheckSigningCertificate( XmlElement signingCertificate, X509Certificate2 signer )
    {
        var ns = signingCertificate.NamespaceURI;

        foreach ( var cert in Children( signingCertificate, "Cert", ns ) )
        {
            var digest = Children( cert, "CertDigest", ns ).FirstOrDefault();

            if ( digest == null || DigestMatches( digest, signer ) == false )
                continue;

            return IssuerSerialMatches( cert, ns, signer ) == true
                ? null
                : "The issuer and serial number in xades:SigningCertificate do not match the certificate which verified the signature.";
        }

        return "xades:SigningCertificate does not identify the certificate which verified the signature.";
    }


    /// <summary>
    /// Whether the digest of <paramref name="signer" /> is that in <c>CertDigest</c>.
    /// </summary>
    private static bool DigestMatches( XmlElement digest, X509Certificate2 signer )
    {
        var method = Children( digest, "DigestMethod", XmlNs.DigSig ).FirstOrDefault()?.GetAttribute( "Algorithm" );
        var value = Children( digest, "DigestValue", XmlNs.DigSig ).FirstOrDefault()?.InnerText;

        if ( value == null )
            return false;

        // SHA-1: identifies a certificate in many existing signatures, and finding
        // another certificate with the same digest would need a second preimage
        HashAlgorithmName? algorithm = method switch
        {
            SignedXml.XmlDsigSHA1Url => HashAlgorithmName.SHA1,
            SignedXml.XmlDsigSHA256Url => HashAlgorithmName.SHA256,
            SignedXml.XmlDsigSHA384Url => HashAlgorithmName.SHA384,
            SignedXml.XmlDsigSHA512Url => HashAlgorithmName.SHA512,
            _ => null,
        };

        if ( algorithm == null )
            return false;

        var expected = Convert.FromBase64String( value );
        var actual = CryptographicOperations.HashData( algorithm.Value, signer.RawData );

        return actual.AsSpan().SequenceEqual( expected );
    }


    /// <summary>
    /// Whether the issuer and serial number of a <c>Cert</c>, when present, are
    /// those of <paramref name="signer" />.
    /// </summary>
    /// <remarks>
    /// The issuer name of <c>IssuerSerial</c> is not compared: a distinguished
    /// name has many string forms, and the digest already identifies the
    /// certificate. <c>IssuerSerialV2</c> holds the issuer name as DER, copied
    /// from the certificate, so it is compared.
    /// </remarks>
    private static bool IssuerSerialMatches( XmlElement cert, string ns, X509Certificate2 signer )
    {
        if ( Children( cert, "IssuerSerial", ns ).FirstOrDefault() is { } issuerSerial )
        {
            var number = Children( issuerSerial, "X509SerialNumber", XmlNs.DigSig ).FirstOrDefault()?.InnerText.Trim();

            return BigInteger.TryParse( number, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var serial ) == true
                && SerialMatches( serial, signer );
        }

        if ( Children( cert, "IssuerSerialV2", ns ).FirstOrDefault() is { } issuerSerialV2 )
        {
            try
            {
                var reader = new AsnReader( Convert.FromBase64String( issuerSerialV2.InnerText ), AsnEncodingRules.DER );
                var sequence = reader.ReadSequence();
                reader.ThrowIfNotEmpty();

                var names = sequence.ReadSequence();
                var serial = sequence.ReadInteger();
                sequence.ThrowIfNotEmpty();

                var directoryName = new Asn1Tag( TagClass.ContextSpecific, 4, isConstructed: true );
                var issuerMatches = false;

                while ( names.HasData == true )
                {
                    if ( names.PeekTag().HasSameClassAndValue( directoryName ) == true )
                    {
                        var name = names.ReadSequence( directoryName );
                        issuerMatches |= name.ReadEncodedValue().Span.SequenceEqual( signer.IssuerName.RawData );
                    }
                    else
                    {
                        names.ReadEncodedValue();
                    }
                }

                return issuerMatches == true && SerialMatches( serial, signer );
            }
            catch ( AsnContentException )
            {
                return false;
            }
        }

        return true;
    }


    /// <summary>
    /// Whether <paramref name="serial" /> is the serial number of <paramref name="certificate" />.
    /// </summary>
    /// <remarks>
    /// A serial number should be positive, but some certificates encode one
    /// with the high bit set: writers then differ on its sign, so both are accepted.
    /// </remarks>
    private static bool SerialMatches( BigInteger serial, X509Certificate2 certificate )
    {
        var bytes = certificate.SerialNumberBytes.Span;

        return serial == new BigInteger( bytes, isUnsigned: true, isBigEndian: true )
            || serial == new BigInteger( bytes, isUnsigned: false, isBigEndian: true );
    }


    /// <summary>
    /// The only child element with that name: <c>null</c> when there is none,
    /// or more than one.
    /// </summary>
    private static XmlElement? Single( XmlElement parent, string localName, string ns )
    {
        var children = Children( parent, localName, ns ).ToList();

        return children.Count == 1 ? children[ 0 ] : null;
    }


    /// <summary>
    /// Child elements with that name.
    /// </summary>
    private static IEnumerable<XmlElement> Children( XmlElement parent, string localName, string ns )
    {
        foreach ( XmlNode child in parent.ChildNodes )
        {
            if ( child is XmlElement element && element.LocalName == localName && element.NamespaceURI == ns )
                yield return element;
        }
    }
}
