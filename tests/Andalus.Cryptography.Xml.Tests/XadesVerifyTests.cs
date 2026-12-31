using Andalus.Cryptography.Xml.Internals;
using Microsoft.Extensions.DependencyInjection;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests;

/// <summary>
/// Verification of XAdES properties: the signed signing certificate property
/// must identify the certificate which verified the signature.
/// </summary>
[Collection( nameof( Fixture ) )]
public class XadesVerifyTests
{
    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;
    private static readonly XmlNamespaceManager Ns = XmlNs.CreateManager();


    /// <summary />
    public XadesVerifyTests( Fixture fixture )
    {
        _f = fixture;
        _cp = fixture.Services.GetRequiredService<ICryptoProvider>();
    }


    /// <summary />
    [Theory]
    [InlineData( SignatureProfile.XadesTs101_903, SignatureType.Enveloped )]
    [InlineData( SignatureProfile.XadesTs101_903, SignatureType.Enveloping )]
    [InlineData( SignatureProfile.XadesTs101_903, SignatureType.Detached )]
    [InlineData( SignatureProfile.XadesEn319_132, SignatureType.Enveloped )]
    [InlineData( SignatureProfile.XadesEn319_132, SignatureType.Enveloping )]
    [InlineData( SignatureProfile.XadesEn319_132, SignatureType.Detached )]
    public async Task SigningCertificateIsValid( SignatureProfile profile, SignatureType signatureType )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var (doc, signed) = await SignAsync( b, b.Certificate, profile, signatureType );

        foreach ( var certificate in new[] { b.Certificate, null } )
        {
            var (isValid, result) = Verify( doc, signed, signatureType, certificate );

            Assert.True( isValid, result?.Error );

            if ( result != null )
            {
                Assert.Null( result.Error );
                Assert.Equal( b.Certificate.Thumbprint, result.Certificate!.Thumbprint );
            }
        }
    }


    /// <summary>
    /// A certificate with the signing key is not enough: it must be the one
    /// which the signer signed.
    /// </summary>
    [Theory]
    [InlineData( SignatureProfile.XadesTs101_903, SignatureType.Enveloped )]
    [InlineData( SignatureProfile.XadesTs101_903, SignatureType.Enveloping )]
    [InlineData( SignatureProfile.XadesTs101_903, SignatureType.Detached )]
    [InlineData( SignatureProfile.XadesEn319_132, SignatureType.Enveloped )]
    [InlineData( SignatureProfile.XadesEn319_132, SignatureType.Enveloping )]
    [InlineData( SignatureProfile.XadesEn319_132, SignatureType.Detached )]
    public async Task OtherCertificateWithSameKeyIsNotValid( SignatureProfile profile, SignatureType signatureType )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var other = await OtherCertificateAsync( b );
        var (doc, signed) = await SignAsync( b, b.Certificate, profile, signatureType );

        var (isValid, result) = Verify( doc, signed, signatureType, other );

        Assert.False( isValid );

        if ( result != null )
        {
            Assert.Contains( "does not identify the certificate", result.Error );
            Assert.Null( result.Certificate );
            Assert.Null( result.SignedObject );
        }
    }


    /// <summary>
    /// The key info is not signed: a certificate with the same key put in its
    /// place must not be reported as the signer.
    /// </summary>
    [Fact]
    public async Task SubstitutedKeyInfoCertificateIsNotValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var other = await OtherCertificateAsync( b );

        var (_, xades) = await SignAsync( b, b.Certificate, SignatureProfile.XadesTs101_903, SignatureType.Enveloped );
        SubstituteKeyInfo( xades, other );

        var result = Assert.Single( XmlDigSig.Verify( xades ).Signatures );
        Assert.False( result.IsValid );
        Assert.Contains( "does not identify the certificate", result.Error );

        // Without XAdES, nothing binds the certificate to the signature
        var (_, plain) = await SignAsync( b, b.Certificate, SignatureProfile.XmlDigSig, SignatureType.Enveloped );
        SubstituteKeyInfo( plain, other );

        var plainResult = Assert.Single( XmlDigSig.Verify( plain ).Signatures );
        Assert.True( plainResult.IsValid );
        Assert.Equal( other.Thumbprint, plainResult.Certificate!.Thumbprint );
    }


    /// <summary />
    [Fact]
    public async Task PlainSignatureWithOtherCertificateIsValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var other = await OtherCertificateAsync( b );
        var (_, signed) = await SignAsync( b, b.Certificate, SignatureProfile.XmlDigSig, SignatureType.Enveloped );

        Assert.True( XmlDigSig.Verify( signed, other ).IsValid );
    }


    /// <summary />
    [Fact]
    public async Task StrippedPropertiesAreNotValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var (_, signed) = await SignAsync( b, b.Certificate, SignatureProfile.XadesTs101_903, SignatureType.Enveloped );

        var obj = signed.SelectSingleNode( "//ds:Object[x132:QualifyingProperties]", Ns )!;
        obj.ParentNode!.RemoveChild( obj );

        Assert.False( XmlDigSig.Verify( signed, b.Certificate ).IsValid );
        Assert.False( XmlDigSig.Verify( signed ).IsValid );
    }


    /// <summary>
    /// Target is outside xades:SignedProperties: it is not signed, so it is checked.
    /// </summary>
    [Fact]
    public async Task PropertiesOfOtherSignatureAreNotValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var (_, signed) = await SignAsync( b, b.Certificate, SignatureProfile.XadesTs101_903, SignatureType.Enveloped );

        ( (XmlElement) signed.SelectSingleNode( "//x132:QualifyingProperties", Ns )! ).SetAttribute( "Target", "#other" );

        var result = Assert.Single( XmlDigSig.Verify( signed, b.Certificate ).Signatures );
        Assert.False( result.IsValid );
        Assert.Contains( "does not target this signature", result.Error );
    }


    /// <summary />
    [Fact]
    public async Task SecondQualifyingPropertiesIsNotValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var (_, signed) = await SignAsync( b, b.Certificate, SignatureProfile.XadesTs101_903, SignatureType.Enveloped );

        // Enveloped: the whole ds:Signature is outside what the signature signs
        var obj = (XmlElement) signed.SelectSingleNode( "//ds:Object[x132:QualifyingProperties]", Ns )!;
        var copy = (XmlElement) obj.CloneNode( true );
        copy.RemoveAttribute( "Id" );
        copy.SelectSingleNode( "x132:QualifyingProperties/x132:SignedProperties/@Id", Ns )!.Value = "copy";
        obj.ParentNode!.AppendChild( copy );

        var result = Assert.Single( XmlDigSig.Verify( signed, b.Certificate ).Signatures );
        Assert.False( result.IsValid );
        Assert.Contains( "more than one xades:QualifyingProperties", result.Error );
    }


    /// <summary />
    [Fact]
    public void CraftedSignatureIsValid()
    {
        var c = Crafted.Value;
        var signed = SignCrafted( c.Certificate );

        Assert.True( XmlDigSig.Verify( signed, c.Certificate ).IsValid );
        Assert.True( XmlDigSig.Verify( signed ).IsValid );
    }


    /// <summary>
    /// The signing certificate properties as the ETSI schema defines them, and
    /// as other implementations write them.
    /// </summary>
    [Theory]
    [InlineData( "V1", SignedXml.XmlDsigSHA1Url )]
    [InlineData( "V1", SignedXml.XmlDsigSHA256Url )]
    [InlineData( "V1", SignedXml.XmlDsigSHA512Url )]
    [InlineData( "V2", SignedXml.XmlDsigSHA256Url )]
    [InlineData( "V2 without IssuerSerialV2", SignedXml.XmlDsigSHA384Url )]
    public void SigningCertificateFormsAreValid( string form, string digestMethod )
    {
        var c = Crafted.Value;
        var property = form switch
        {
            "V1" => V1( c.Certificate, digestMethod ),
            "V2" => V2( c.Certificate, digestMethod, IssuerSerialV2( c.Certificate ) ),
            _ => V2( c.Certificate, digestMethod, null ),
        };

        var signed = SignCrafted( c.Certificate, [ property ] );

        var result = Assert.Single( XmlDigSig.Verify( signed, c.Certificate ).Signatures );
        Assert.True( result.IsValid, result.Error );
    }


    /// <summary>
    /// Signing certificate properties which are signed, but do not identify the
    /// certificate which verified the signature.
    /// </summary>
    [Theory]
    [InlineData( "digest of other certificate", "does not identify the certificate" )]
    [InlineData( "unknown digest method", "does not identify the certificate" )]
    [InlineData( "no DigestValue", "does not identify the certificate" )]
    [InlineData( "no Cert", "does not identify the certificate" )]
    [InlineData( "other serial number", "issuer and serial number" )]
    [InlineData( "serial number not a number", "issuer and serial number" )]
    [InlineData( "IssuerSerialV2 of other certificate", "issuer and serial number" )]
    [InlineData( "IssuerSerialV2 not DER", "issuer and serial number" )]
    [InlineData( "no signing certificate", "has no xades:SigningCertificate" )]
    [InlineData( "two signing certificates", "more than one signing certificate" )]
    public void WrongSigningCertificateIsNotValid( string malformation, string error )
    {
        var c = Crafted.Value;
        var cert = c.Certificate;

        string[] properties = malformation switch
        {
            "digest of other certificate" => [ V1( c.Other, SignedXml.XmlDsigSHA256Url ) ],
            "unknown digest method" => [ V1( cert, "urn:unknown" ) ],
            "no DigestValue" => [ $"<xades:SigningCertificate xmlns:xades='{XmlNs.Xades132}' xmlns:ds='{XmlNs.DigSig}'><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm='{SignedXml.XmlDsigSHA256Url}' /></xades:CertDigest></xades:Cert></xades:SigningCertificate>" ],
            "no Cert" => [ $"<xades:SigningCertificate xmlns:xades='{XmlNs.Xades132}' />" ],
            "other serial number" => [ V1( cert, SignedXml.XmlDsigSHA256Url, serial: "12345" ) ],
            "serial number not a number" => [ V1( cert, SignedXml.XmlDsigSHA256Url, serial: "0x12" ) ],
            "IssuerSerialV2 of other certificate" => [ V2( cert, SignedXml.XmlDsigSHA256Url, IssuerSerialV2( c.Other ) ) ],
            "IssuerSerialV2 not DER" => [ V2( cert, SignedXml.XmlDsigSHA256Url, "AAAA" ) ],
            "no signing certificate" => [],
            "two signing certificates" => [ V1( cert, SignedXml.XmlDsigSHA256Url ), V2( cert, SignedXml.XmlDsigSHA256Url, null ) ],
            _ => throw new ArgumentOutOfRangeException( nameof( malformation ) ),
        };

        var signed = SignCrafted( cert, properties );

        foreach ( var certificate in new[] { cert, null } )
        {
            var result = Assert.Single( XmlDigSig.Verify( signed, certificate ).Signatures );

            Assert.False( result.IsValid );
            Assert.Contains( error, result.Error );
        }
    }


    /// <summary />
    [Fact]
    public void UnsignedPropertiesAreNotValid()
    {
        var c = Crafted.Value;
        var signed = SignCrafted( c.Certificate, referenceProperties: false );

        var result = Assert.Single( XmlDigSig.Verify( signed, c.Certificate ).Signatures );
        Assert.False( result.IsValid );
        Assert.Contains( "xades:SignedProperties is not signed", result.Error );
    }


    /// <summary>
    /// The signed properties are kept, so that their digest still matches, but
    /// are no longer in xades:QualifyingProperties.
    /// </summary>
    [Fact]
    public void SignedPropertiesWithoutQualifyingPropertiesAreNotValid()
    {
        var c = Crafted.Value;
        var signed = SignCrafted( c.Certificate );

        var qualifying = signed.SelectSingleNode( "//x132:QualifyingProperties", Ns )!;
        var properties = qualifying.SelectSingleNode( "x132:SignedProperties", Ns )!;
        qualifying.ParentNode!.ReplaceChild( properties, qualifying );

        AssertNotValid( signed, "has no xades:QualifyingProperties" );
    }


    /// <summary>
    /// A second xades:SignedProperties can be added without breaking the
    /// signature: which of the two is signed would be ambiguous.
    /// </summary>
    [Fact]
    public void SecondSignedPropertiesIsNotValid()
    {
        var c = Crafted.Value;
        var signed = SignCrafted( c.Certificate );

        var properties = signed.SelectSingleNode( "//x132:SignedProperties", Ns )!;
        var copy = (XmlElement) properties.CloneNode( true );
        copy.SetAttribute( "Id", "copy" );
        properties.ParentNode!.AppendChild( copy );

        AssertNotValid( signed, "exactly one xades:SignedProperties" );
    }


    /// <summary>
    /// The signature itself is valid: it was made over these properties.
    /// </summary>
    [Theory]
    [InlineData( "no SignedProperties", false, "exactly one xades:SignedProperties" )]
    [InlineData( "no Id", false, "xades:SignedProperties is not signed" )]
    [InlineData( "no SignedSignatureProperties", true, "exactly one xades:SignedSignatureProperties" )]
    [InlineData( "two SignedSignatureProperties", true, "exactly one xades:SignedSignatureProperties" )]
    public void MalformedPropertiesAreNotValid( string malformation, bool referenceProperties, string error )
    {
        var c = Crafted.Value;

        var signed = SignCrafted( c.Certificate, referenceProperties: referenceProperties, edit: qualifying =>
        {
            var properties = (XmlElement) qualifying.SelectSingleNode( "x132:SignedProperties", Ns )!;
            var signatureProperties = properties.SelectSingleNode( "x132:SignedSignatureProperties", Ns )!;

            switch ( malformation )
            {
                case "no SignedProperties":
                    qualifying.RemoveChild( properties );
                    break;

                case "no Id":
                    properties.RemoveAttribute( "Id" );
                    break;

                case "no SignedSignatureProperties":
                    properties.RemoveChild( signatureProperties );
                    break;

                case "two SignedSignatureProperties":
                    properties.AppendChild( signatureProperties.CloneNode( true ) );
                    break;

                default:
                    throw new ArgumentOutOfRangeException( nameof( malformation ) );
            }
        } );

        AssertNotValid( signed, error );
    }


    /// <summary>
    /// Without a certificate in the key info, the signing certificate property
    /// can be checked only against one the caller supplies.
    /// </summary>
    [Fact]
    public async Task KeyValueOnlyNeedsCertificate()
    {
        var c = Crafted.Value;
        var signed = SignCrafted( c.Certificate, keyInfoCertificate: false );

        Assert.True( XmlDigSig.Verify( signed, c.Certificate ).IsValid );

        var result = Assert.Single( XmlDigSig.Verify( signed ).Signatures );
        Assert.False( result.IsValid );
        Assert.Contains( "No certificate to check", result.Error );
    }


    /// <summary />
    private async Task<(XmlDocument Document, XmlDocument Signed)> SignAsync( Fixture.Bundle b, X509Certificate2 certificate, SignatureProfile profile, SignatureType signatureType )
    {
        var doc = Load( "<root><data>value</data></root>" );

        var signed = await XmlDigSig.SignAsync( signatureType, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = profile,
            Certificate = certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
        }, cancellationToken: TestContext.Current.CancellationToken );

        return (doc, signed);
    }


    /// <summary>
    /// The crafted signature is rejected with this error, whether or not the
    /// caller supplies the certificate.
    /// </summary>
    private static void AssertNotValid( XmlDocument signed, string error )
    {
        foreach ( var certificate in new[] { Crafted.Value.Certificate, null } )
        {
            var result = Assert.Single( XmlDigSig.Verify( signed, certificate ).Signatures );

            Assert.False( result.IsValid );
            Assert.Contains( error, result.Error );
        }
    }


    /// <summary>
    /// Verifies a signature of any type. Detached verification reports validity
    /// only: there is no result for it.
    /// </summary>
    private static (bool IsValid, VerifySignatureResult? Result) Verify( XmlDocument doc, XmlDocument signed, SignatureType signatureType, X509Certificate2? certificate )
    {
        if ( signatureType == SignatureType.Detached )
            return (certificate != null ? XmlDigSig.VerifyDetached( doc, signed, certificate ) : XmlDigSig.VerifyDetached( doc, signed ), null);

        var result = signatureType == SignatureType.Enveloping
            ? XmlDigSig.VerifyEnveloping( signed, certificate )
            : XmlDigSig.Verify( signed, certificate );

        var signature = Assert.Single( result.Signatures );
        Assert.Equal( result.IsValid, signature.IsValid );

        return (signature.IsValid, signature);
    }


    /// <summary>
    /// Another certificate, from another issuer, for the same key.
    /// </summary>
    private async Task<X509Certificate2> OtherCertificateAsync( Fixture.Bundle b )
    {
        var csr = await CsrSigner.CreateAsync( _cp, b.KeyReference, new CsrData()
        {
            CommonName = "Other " + Guid.NewGuid(),
            Country = "PT",
        } );

        var cert = await X509.SelfSignAsync( _cp, b.KeyReference, csr );
        return cert.ToX509Certificate2();
    }


    /// <summary />
    private static void SubstituteKeyInfo( XmlDocument signed, X509Certificate2 certificate )
    {
        signed.SelectSingleNode( "//ds:KeyInfo/ds:X509Data/ds:X509Certificate", Ns )!.InnerText = Convert.ToBase64String( certificate.RawData );
    }


    /// <summary>
    /// An enveloped XAdES signature, signed with a key outside the library, so
    /// that its signing certificate properties can be anything.
    /// </summary>
    /// <param name="certificate">Certificate whose key signs.</param>
    /// <param name="signingCertificates">
    /// Signing certificate properties, as XML; <c>null</c> for those which the
    /// library writes.
    /// </param>
    /// <param name="referenceProperties">Whether a reference signs xades:SignedProperties.</param>
    /// <param name="keyInfoCertificate">Whether the key info holds the certificate, or only the key.</param>
    /// <param name="edit">Changes xades:QualifyingProperties before it is signed.</param>
    private static XmlDocument SignCrafted(
        X509Certificate2 certificate,
        string[]? signingCertificates = null,
        bool referenceProperties = true,
        bool keyInfoCertificate = true,
        Action<XmlElement>? edit = null )
    {
        var doc = Load( "<root><data>value</data></root>" );
        var key = certificate.GetRSAPrivateKey()!;

        var signedXml = new AndalusSignedXml( doc ) { SigningKey = key };
        signedXml.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signedXml.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url;
        signedXml.Signature.Id = "sig";

        var content = new Reference( "" ) { DigestMethod = SignedXml.XmlDsigSHA256Url };
        content.AddTransform( new XmlDsigEnvelopedSignatureTransform() );
        content.AddTransform( new XmlDsigExcC14NTransform() );
        signedXml.AddReference( content );

        var qualifying = XadesTs101903.BuildXadesObject( new XmlDocument() { PreserveWhitespace = true }, certificate, "props" );
        qualifying.SetAttribute( "Target", "#sig" );

        if ( signingCertificates != null )
        {
            var ssp = qualifying.SelectSingleNode( "x132:SignedProperties/x132:SignedSignatureProperties", Ns )!;
            ssp.RemoveChild( ssp.SelectSingleNode( "x132:SigningCertificate", Ns )! );

            foreach ( var xml in signingCertificates )
            {
                var fragment = new XmlDocument() { PreserveWhitespace = true };
                fragment.LoadXml( xml );
                ssp.AppendChild( qualifying.OwnerDocument.ImportNode( fragment.DocumentElement!, true ) );
            }
        }

        edit?.Invoke( qualifying );

        signedXml.AddObject( new DataObject( "xades", "", "", qualifying ) );

        if ( referenceProperties == true )
        {
            var properties = new Reference( "#props" ) { Type = XadesVerifier.SignedPropertiesType, DigestMethod = SignedXml.XmlDsigSHA256Url };
            properties.AddTransform( new XmlDsigExcC14NTransform() );
            signedXml.AddReference( properties );
        }

        var keyInfo = new KeyInfo();
        keyInfo.AddClause( keyInfoCertificate == true ? new KeyInfoX509Data( certificate ) : new RSAKeyValue( key ) );
        signedXml.KeyInfo = keyInfo;

        signedXml.ComputeSignature();
        doc.DocumentElement!.AppendChild( doc.ImportNode( signedXml.GetXml(), true ) );

        return doc;
    }


    /// <summary />
    private static string V1( X509Certificate2 certificate, string digestMethod, string? serial = null )
    {
        serial ??= new BigInteger( certificate.SerialNumberBytes.Span, isUnsigned: true, isBigEndian: true ).ToString();

        return $"<xades:SigningCertificate xmlns:xades='{XmlNs.Xades132}' xmlns:ds='{XmlNs.DigSig}'>"
            + $"<xades:Cert>{CertDigest( certificate, digestMethod )}"
            + $"<xades:IssuerSerial><ds:X509IssuerName>{certificate.Issuer}</ds:X509IssuerName><ds:X509SerialNumber>{serial}</ds:X509SerialNumber></xades:IssuerSerial>"
            + "</xades:Cert></xades:SigningCertificate>";
    }


    /// <summary>
    /// SigningCertificateV2 as the ETSI schema defines it: in the 1.3.2 namespace.
    /// </summary>
    private static string V2( X509Certificate2 certificate, string digestMethod, string? issuerSerialV2 )
    {
        var issuerSerial = issuerSerialV2 != null ? $"<xades:IssuerSerialV2>{issuerSerialV2}</xades:IssuerSerialV2>" : "";

        return $"<xades:SigningCertificateV2 xmlns:xades='{XmlNs.Xades132}' xmlns:ds='{XmlNs.DigSig}'>"
            + $"<xades:Cert>{CertDigest( certificate, digestMethod )}{issuerSerial}</xades:Cert>"
            + "</xades:SigningCertificateV2>";
    }


    /// <summary />
    private static string CertDigest( X509Certificate2 certificate, string digestMethod )
    {
        var hash = digestMethod switch
        {
            SignedXml.XmlDsigSHA1Url => SHA1.HashData( certificate.RawData ),
            SignedXml.XmlDsigSHA384Url => SHA384.HashData( certificate.RawData ),
            SignedXml.XmlDsigSHA512Url => SHA512.HashData( certificate.RawData ),
            _ => SHA256.HashData( certificate.RawData ),
        };

        return $"<xades:CertDigest><ds:DigestMethod Algorithm='{digestMethod}' /><ds:DigestValue>{Convert.ToBase64String( hash )}</ds:DigestValue></xades:CertDigest>";
    }


    /// <summary>
    /// IssuerSerialV2 of a certificate, as the library writes it.
    /// </summary>
    private static string IssuerSerialV2( X509Certificate2 certificate )
    {
        var elem = XadesEn319132.BuildXadesObject( new XmlDocument() { PreserveWhitespace = true }, certificate, null );
        return elem.SelectSingleNode( "//x132:IssuerSerialV2", Ns )!.InnerText;
    }


    /// <summary />
    private static XmlDocument Load( string xml )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( xml );
        return doc;
    }


    /// <summary>
    /// An RSA key outside the library, with two certificates from different
    /// issuers.
    /// </summary>
    private static readonly Lazy<(X509Certificate2 Certificate, X509Certificate2 Other)> Crafted = new( () =>
    {
        // Not disposed: the certificates use it as their private key
        var rsa = RSA.Create( 2048 );

        X509Certificate2 Create( string subject )
        {
            var request = new CertificateRequest( subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1 );
            return request.CreateSelfSigned( DateTimeOffset.UtcNow.AddDays( -1 ), DateTimeOffset.UtcNow.AddYears( 1 ) );
        }

        return (Create( "CN=Crafted, C=PT" ), Create( "CN=Other, C=PT" ));
    } );
}
