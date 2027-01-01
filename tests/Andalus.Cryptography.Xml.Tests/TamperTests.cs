using Microsoft.Extensions.DependencyInjection;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests;

/// <summary>
/// Changes to a document after it was signed: either the signature is no longer
/// valid, or what the result says was signed is unchanged.
/// </summary>
[Collection( nameof( Fixture ) )]
public class TamperTests
{
    private const string Xml = "<invoice><total>1000</total></invoice>";

    private static readonly XPathExclusion Exclusion = XPathExclusion.From( "not( ancestor-or-self::unsigned )" );

    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;


    /// <summary />
    public TamperTests( Fixture fixture )
    {
        _f = fixture;
        _cp = fixture.Services.GetRequiredService<ICryptoProvider>();
    }


    /// <summary>
    /// The signed object is what was digested, and not the element in the document.
    /// </summary>
    [Theory]
    [InlineData( "1000<", "10<!-- -->00<" )]
    [InlineData( "1000<", "10<![CDATA[00]]><" )]
    [InlineData( "</total>", "</total><unsigned>2</unsigned>" )]
    [InlineData( "<total>", "<unsigned><total>1</total></unsigned><total>" )]
    public async Task SignedObjectIsWhatWasSigned( string from, string to )
    {
        foreach ( var canonicalization in new[] { XmlCanonicalization.XmlDsigC14NTransform, XmlCanonicalization.XmlDsigC14N11Transform, XmlCanonicalization.XmlDsigExcC14NTransform } )
        {
            var signed = await SignAsync( SignatureType.Enveloping, canonicalization, xpath: true );
            var tampered = Load( Replace( signed, from, to ) );

            var signature = Assert.Single( XmlDigSig.VerifyEnveloping( tampered, Certificate, [ Exclusion ] ).Signatures );
            Assert.True( signature.IsValid, signature.Error );

            var obj = signature.SignedObject!;
            Assert.Equal( "Object", obj.LocalName );
            Assert.NotSame( tampered, obj.OwnerDocument );
            Assert.Equal( "1000", Assert.Single( obj.GetElementsByTagName( "total" ).Cast<XmlNode>() ).FirstChild!.Value );
            Assert.Empty( obj.GetElementsByTagName( "unsigned" ) );
        }
    }


    /// <summary>
    /// A default attribute is not digested: the signature would stay valid.
    /// </summary>
    [Theory]
    [InlineData( SignatureType.Enveloped, "<!DOCTYPE invoice [<!ATTLIST total currency CDATA 'USD'>]>" )]
    [InlineData( SignatureType.Enveloped, "<!DOCTYPE invoice>" )]
    [InlineData( SignatureType.Enveloping, "<!DOCTYPE Signature [<!ATTLIST total currency CDATA 'USD'>]>" )]
    [InlineData( SignatureType.Enveloping, "<!DOCTYPE Signature>" )]
    public async Task DocumentTypeIsNotValid( SignatureType type, string dtd )
    {
        var signed = await SignAsync( type );

        Assert.True( Verify( type, Load( signed ) ).IsValid );

        var signature = Verify( type, Load( dtd + signed ) );
        Assert.False( signature.IsValid );
        Assert.Contains( "DTD", signature.Error );
        Assert.Null( signature.SignedObject );
        Assert.Null( signature.SignedDocument );
    }


    /// <summary>
    /// Neither the document nor its detached signature can have one.
    /// </summary>
    [Fact]
    public async Task DocumentTypeOfDetachedIsNotValid()
    {
        var signed = await SignAsync( SignatureType.Detached );

        Assert.True( XmlDigSig.VerifyDetached( Load( Xml ), Load( signed ), Certificate ).IsValid );
        Assert.False( XmlDigSig.VerifyDetached( Load( "<!DOCTYPE invoice [<!ATTLIST total currency CDATA 'USD'>]>" + Xml ), Load( signed ), Certificate ).IsValid );
        Assert.False( XmlDigSig.VerifyDetached( Load( Xml ), Load( "<!DOCTYPE Signature>" + signed ), Certificate ).IsValid );
    }


    /// <summary>
    /// The result of a detached signature says what was signed, and by whom.
    /// </summary>
    [Theory]
    [InlineData( "1000<", "10<!-- -->00<" )]
    [InlineData( "1000<", "10<![CDATA[00]]><" )]
    [InlineData( "</total>", "</total><unsigned>2</unsigned>" )]
    public async Task DetachedSignedDocumentIsWhatWasSigned( string from, string to )
    {
        var signed = Load( await SignAsync( SignatureType.Detached, xpath: true ) );

        foreach ( var certificate in new[] { Certificate, null } )
        {
            var result = XmlDigSig.VerifyDetached( Load( Replace( Xml, from, to ) ), signed, certificate, [ Exclusion ] );
            var signature = Assert.Single( result.Signatures );

            Assert.True( result.IsValid, signature.Error );
            Assert.True( result.HasSignatures );
            Assert.Equal( Xml, signature.SignedDocument!.OuterXml );
            Assert.Equal( "1000", signature.SignedDocument.GetElementsByTagName( "total" )[ 0 ]!.FirstChild!.Value );
            Assert.Equal( Certificate.Thumbprint, signature.Certificate!.Thumbprint );
            Assert.Null( signature.SignedObject );
        }
    }


    /// <summary />
    [Fact]
    public async Task DetachedWhichIsNotValidSaysWhy()
    {
        var signed = Load( await SignAsync( SignatureType.Detached, xpath: true ) );

        var notAllowed = Assert.Single( XmlDigSig.VerifyDetached( Load( Xml ), signed, Certificate ).Signatures );
        Assert.Contains( "XPath transform which is not allowed", notAllowed.Error );

        var changed = Assert.Single( XmlDigSig.VerifyDetached( Load( Replace( Xml, "1000", "2000" ) ), signed, Certificate, [ Exclusion ] ).Signatures );
        Assert.False( changed.IsValid );
        Assert.Null( changed.SignedDocument );
        Assert.Null( changed.Certificate );

        // Not a signature
        var none = XmlDigSig.VerifyDetached( Load( Xml ), Load( Xml ), Certificate );
        Assert.False( none.IsValid );
        Assert.False( none.HasSignatures );
        Assert.Empty( none.Signatures );
    }


    /// <summary>
    /// Several threads can verify at the same time.
    /// </summary>
    [Fact]
    public async Task VerifyIsThreadSafe()
    {
        var signed = new List<(SignatureType Type, string Xml)>();

        foreach ( var type in new[] { SignatureType.Enveloped, SignatureType.Enveloping } )
        {
            signed.Add( (type, await SignAsync( type )) );
            signed.Add( (type, await SignAsync( type, XmlCanonicalization.XmlDsigC14N11Transform, xpath: true )) );
        }

        var errors = new ConcurrentBag<string>();

        Parallel.For( 0, 2000, new ParallelOptions() { MaxDegreeOfParallelism = 6 }, i =>
        {
            var (type, xml) = signed[ i % signed.Count ];

            try
            {
                var signature = Verify( type, Load( xml ) );

                if ( signature.IsValid == false )
                    errors.Add( signature.Error ?? "not valid" );
            }
            catch ( Exception ex )
            {
                errors.Add( ex.ToString() );
            }
        } );

        Assert.Empty( errors );
    }


    /// <summary>
    /// <see cref="SignedXml.SafeCanonicalizationMethods" /> is a single list for the
    /// whole process: changing it also changes what other code accepts.
    /// </summary>
    [Fact]
    public async Task OtherCodeIsNotAffected()
    {
        foreach ( var type in new[] { SignatureType.Enveloped, SignatureType.Enveloping } )
        {
            var signed = await SignAsync( type, XmlCanonicalization.XmlDsigC14N11Transform, xpath: true );
            Assert.True( Verify( type, Load( signed ) ).IsValid );
        }

        Assert.Equal(
            [
                SignedXml.XmlDsigC14NTransformUrl,
                SignedXml.XmlDsigC14NWithCommentsTransformUrl,
                SignedXml.XmlDsigExcC14NTransformUrl,
                SignedXml.XmlDsigExcC14NWithCommentsTransformUrl,
            ],
            new SignedXml().SafeCanonicalizationMethods );
    }


    /// <summary>
    /// A reference to the key info of a detached signature, which is not in the
    /// signed document: with each canonicalization, since some are not .NET's.
    /// </summary>
    [Theory]
    [InlineData( SignedXml.XmlDsigC14NTransformUrl )]
    [InlineData( "http://www.w3.org/2006/12/xml-c14n11" )]
    public void DetachedKeyInfoReferenceIsChecked( string canonicalization )
    {
        using var rsa = RSA.Create( 2048 );
        var key = new RSAKeyValue( rsa ).GetXml().OuterXml;

        string SignatureWith( string signedInfo, string value ) =>
            $"<Signature xmlns='{XmlNs.DigSig}'>{signedInfo}<SignatureValue>{value}</SignatureValue><KeyInfo Id='key-info'>{key}</KeyInfo></Signature>";

        string ReferenceTo( string uri, string xml ) =>
            $"<Reference URI='{uri}'><Transforms><Transform Algorithm='{canonicalization}'/></Transforms><DigestMethod Algorithm='{SignedXml.XmlDsigSHA256Url}'/>"
            + $"<DigestValue>{Convert.ToBase64String( SHA256.HashData( Canonicalize( xml ) ) )}</DigestValue></Reference>";

        var signedInfo = $"<SignedInfo xmlns='{XmlNs.DigSig}'><CanonicalizationMethod Algorithm='{canonicalization}'/><SignatureMethod Algorithm='{SignedXml.XmlDsigRSASHA256Url}'/>"
            + ReferenceTo( "", Xml )
            + ReferenceTo( "#key-info", $"<KeyInfo xmlns='{XmlNs.DigSig}' Id='key-info'>{key}</KeyInfo>" )
            + "</SignedInfo>";

        var value = Convert.ToBase64String( rsa.SignData( Canonicalize( signedInfo ), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1 ) );
        var signature = SignatureWith( signedInfo, value );

        Assert.True( XmlDigSig.VerifyDetached( Load( Xml ), Load( signature ) ).IsValid );
        Assert.False( XmlDigSig.VerifyDetached( Load( Xml ), Load( Replace( signature, "</KeyInfo>", "<KeyName>other</KeyName></KeyInfo>" ) ) ).IsValid );
        Assert.False( XmlDigSig.VerifyDetached( Load( Replace( Xml, "1000", "2000" ) ), Load( signature ) ).IsValid );
    }


    /// <summary />
    private static byte[] Canonicalize( string xml )
    {
        var transform = new XmlDsigC14NTransform();
        transform.LoadInput( Load( xml ) );

        using var stream = (MemoryStream) transform.GetOutput( typeof( Stream ) );
        return stream.ToArray();
    }


    /// <summary />
    private X509Certificate2 Certificate => _f.Get( KeyType.EcdsaP256 ).Certificate;


    /// <summary />
    private async Task<string> SignAsync( SignatureType type, XmlCanonicalization canonicalization = XmlCanonicalization.XmlDsigExcC14NTransform, bool xpath = false )
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        var signed = await XmlDigSig.SignAsync( type, Load( Xml ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Canonicalization = canonicalization,
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
            ReferenceTransforms = xpath == true ? [ Exclusion.ToTransform() ] : null,
        }, cancellationToken: TestContext.Current.CancellationToken );

        return signed.OuterXml;
    }


    /// <summary />
    private VerifySignatureResult Verify( SignatureType type, XmlDocument signed )
    {
        return Assert.Single( type == SignatureType.Enveloping
            ? XmlDigSig.VerifyEnveloping( signed, Certificate, [ Exclusion ] ).Signatures
            : XmlDigSig.Verify( signed, Certificate, [ Exclusion ] ).Signatures );
    }


    /// <summary />
    private static string Replace( string xml, string from, string to )
    {
        Assert.Contains( from, xml );
        return xml.Replace( from, to );
    }


    /// <summary />
    private static XmlDocument Load( string xml )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( xml );
        return doc;
    }
}
