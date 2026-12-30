using Andalus.Cryptography.Xml.Placements;
using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests;

/// <summary>
/// Failure paths of verification, and inputs which signing must reject.
/// </summary>
[Collection( nameof( Fixture ) )]
public class VerifyTests
{
    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;


    /// <summary />
    public VerifyTests( Fixture fixture )
    {
        _f = fixture;
        _cp = fixture.Services.GetRequiredService<ICryptoProvider>();
    }


    /// <summary />
    [Fact]
    public void UnsignedDocumentIsNotValid()
    {
        var doc = Load( "<root><data /></root>" );
        var cert = _f.Get( KeyType.EcdsaP256 ).Certificate;

        Assert.False( XmlDigSig.VerifyAll( doc ) );
        Assert.False( XmlDigSig.VerifyAll( doc, cert ) );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.Rsa2048 )]
    public void TamperedContentIsNotValid( KeyType keyType )
    {
        var b = _f.Get( keyType );
        var signed = SignEnveloped( b );

        signed.SelectSingleNode( "/root/data" )!.InnerText = "tampered";

        Assert.False( XmlDigSig.VerifyAll( signed ) );
        Assert.False( XmlDigSig.VerifyAll( signed, b.Certificate ) );

        var result = XmlDigSig.Verify( signed, b.Certificate );
        Assert.True( result.HasSignatures );
        Assert.False( result.IsValid );
        Assert.False( Assert.Single( result.Signatures ).IsValid );
    }


    /// <summary />
    [Fact]
    public void WrongCertificateIsNotValid()
    {
        var signer = _f.Get( KeyType.Rsa2048 );
        var other = _f.Get( KeyType.Rsa3072 );
        var signed = SignEnveloped( signer );

        Assert.True( XmlDigSig.VerifyAll( signed, signer.Certificate ) );
        Assert.False( XmlDigSig.VerifyAll( signed, other.Certificate ) );
    }


    /// <summary />
    [Fact]
    public void DetachedVerifyFailurePaths()
    {
        var signer = _f.Get( KeyType.EcdsaP256 );
        var other = _f.Get( KeyType.EcdsaSecp256k1 );
        var doc = Load( "<root><data>value</data></root>" );

        var signature = XmlDigSig.Sign( SignatureType.Detached, doc, _cp, signer.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions() );

        Assert.True( XmlDigSig.VerifyDetached( doc, signature, signer.Certificate ) );
        Assert.False( XmlDigSig.VerifyDetached( doc, signature, other.Certificate ) );
        Assert.False( XmlDigSig.VerifyDetached( doc, new XmlDocument() { PreserveWhitespace = true } ) );
        Assert.False( XmlDigSig.VerifyDetached( doc, new XmlDocument() { PreserveWhitespace = true }, signer.Certificate ) );
    }


    /// <summary />
    [Fact]
    public void ResultExposesReferenceAndDigest()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = SignEnveloped( b );

        var sig = Assert.Single( XmlDigSig.Verify( signed ).Signatures );

        Assert.Equal( "", sig.RefUri );
        Assert.Equal( 32, Convert.FromBase64String( sig.DigestValue ).Length );
    }


    /// <summary />
    [Fact]
    public void FirstChildPlacementPrependsSignature()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var doc = Load( "<root><data>value</data></root>" );

        var signed = XmlDigSig.Sign( SignatureType.Enveloped, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            EnvelopedSignaturePlacement = new FirstChildPlacement(),
        } );

        Assert.Equal( "Signature", signed.DocumentElement!.FirstChild!.LocalName );
        Assert.True( XmlDigSig.VerifyAll( signed, b.Certificate ) );
    }


    /// <summary />
    [Fact]
    public void PlacementRejectsSignatureFromAnotherDocument()
    {
        var doc = Load( "<root />" );
        var foreign = Load( "<Signature />" ).DocumentElement!;

        Assert.Throws<ArgumentException>( () => new FirstChildPlacement().PlaceSignature( doc, foreign ) );
        Assert.Throws<ArgumentException>( () => new LastChildPlacement().PlaceSignature( doc, foreign ) );
    }


    /// <summary />
    [Theory]
    [InlineData( SignatureProfile.Xades132 )]
    [InlineData( SignatureProfile.Xades141 )]
    public void XadesRequiresCertificate( SignatureProfile profile )
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        Assert.Throws<InvalidOperationException>( () => XmlDigSig.Sign( SignatureType.Enveloped, Load( "<root />" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = profile,
        } ) );
    }


    /// <summary />
    [Fact]
    public void KeyInfoRequiresCertificate()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        Assert.Throws<InvalidOperationException>( () => XmlDigSig.Sign( SignatureType.Enveloped, Load( "<root />" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            AddKeyInfo = KeyInfoPart.Certificate,
        } ) );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.Rsa2048 )]
    public void UnsupportedHashIsRejected( KeyType keyType )
    {
        var b = _f.Get( keyType );

        Assert.Throws<NotSupportedException>( () => XmlDigSig.Sign( SignatureType.Enveloped, Load( "<root />" ), _cp, b.KeyReference, HashAlgorithmName.MD5 ) );
    }


    /// <summary />
    [Fact]
    public void UnknownSignatureTypeIsRejected()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        Assert.Throws<ArgumentOutOfRangeException>( () => XmlDigSig.Sign( (SignatureType) 99, Load( "<root />" ), _cp, b.KeyReference, HashAlgorithmName.SHA256 ) );
    }


    /// <summary>
    /// An enveloping signature signs its own ds:Object: copied into another
    /// document, it is still valid, but vouches for nothing in that document.
    /// </summary>
    [Fact]
    public void EnvelopingSignatureCopiedIntoDocumentIsNotValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var enveloping = SignEnveloping( b, "<order><amount>10</amount></order>" );

        var forged = Load( "<order><amount>1000000</amount></order>" );
        forged.DocumentElement!.AppendChild( forged.ImportNode( enveloping.DocumentElement!, true ) );

        Assert.False( XmlDigSig.Verify( forged, b.Certificate ).IsValid );
        Assert.False( XmlDigSig.Verify( forged ).IsValid );
        Assert.False( XmlDigSig.VerifyAll( forged, b.Certificate ) );
        Assert.False( XmlDigSig.VerifyAll( forged ) );
    }


    /// <summary>
    /// A detached signature must sign the document it is checked against.
    /// </summary>
    [Fact]
    public void EnvelopingSignatureIsNotADetachedSignature()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var enveloping = SignEnveloping( b, "<order><amount>10</amount></order>" );
        var unrelated = Load( "<anything>else</anything>" );

        Assert.False( XmlDigSig.VerifyDetached( unrelated, enveloping, b.Certificate ) );
        Assert.False( XmlDigSig.VerifyDetached( unrelated, enveloping ) );
    }


    /// <summary />
    [Fact]
    public void EnvelopedSignatureIsNotEnveloping()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = SignEnveloped( b );

        var result = XmlDigSig.VerifyEnveloping( signed, b.Certificate );

        Assert.False( result.IsValid );
        Assert.True( result.HasSignatures );
        Assert.Empty( result.Signatures );
    }


    /// <summary />
    [Fact]
    public void UnsignedDocumentIsNotEnveloping()
    {
        var result = XmlDigSig.VerifyEnveloping( Load( "<root />" ) );

        Assert.False( result.IsValid );
        Assert.False( result.HasSignatures );
    }


    /// <summary>
    /// A ds:Object added to a valid enveloping signature leaves it valid: the
    /// signed content is the referenced object, not whichever comes first.
    /// </summary>
    [Fact]
    public void AddedObjectIsNotSignedContent()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = SignEnveloping( b, "<order><amount>10</amount></order>" );

        var fake = signed.CreateElement( "Object", XmlNs.DigSig );
        fake.InnerXml = "<order><amount>1000000</amount></order>";
        signed.DocumentElement!.InsertBefore( fake, signed.SelectSingleNode( "/ds:Signature/ds:Object", XmlNs.Manager ) );

        var result = XmlDigSig.VerifyEnveloping( signed, b.Certificate );

        Assert.True( result.IsValid );
        Assert.Equal( "10", Assert.Single( result.Signatures ).SignedObject!.InnerText );
    }


    /// <summary />
    [Fact]
    public void TamperedEnvelopingContentIsNotValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = SignEnveloping( b, "<order><amount>10</amount></order>" );

        signed.SelectSingleNode( "//amount" )!.InnerText = "1000000";

        var result = XmlDigSig.VerifyEnveloping( signed, b.Certificate );

        Assert.False( result.IsValid );
        Assert.Null( Assert.Single( result.Signatures ).SignedObject );
    }


    /// <summary>
    /// Without a trusted certificate, the result says which certificate from
    /// the document verified the signature, so the caller can check it.
    /// </summary>
    [Fact]
    public void ResultReportsCertificateWhichVerified()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = SignEnveloped( b );

        var embedded = Assert.Single( XmlDigSig.Verify( signed ).Signatures );
        Assert.Equal( b.Certificate.Thumbprint, embedded.Certificate?.Thumbprint );
        Assert.Equal( b.Certificate.Subject, embedded.CertificateSubject );

        var trusted = Assert.Single( XmlDigSig.Verify( signed, b.Certificate ).Signatures );
        Assert.Same( b.Certificate, trusted.Certificate );

        signed.SelectSingleNode( "/root/data" )!.InnerText = "tampered";
        Assert.Null( Assert.Single( XmlDigSig.Verify( signed ).Signatures ).Certificate );
    }


    /// <summary>
    /// The default canonicalization is the same with or without options.
    /// </summary>
    [Theory]
    [InlineData( SignatureType.Enveloped, false )]
    [InlineData( SignatureType.Enveloped, true )]
    [InlineData( SignatureType.Enveloping, false )]
    [InlineData( SignatureType.Enveloping, true )]
    [InlineData( SignatureType.Detached, false )]
    [InlineData( SignatureType.Detached, true )]
    public void DefaultCanonicalizationIsExclusive( SignatureType signatureType, bool withOptions )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var doc = Load( "<root><data>value</data></root>" );

        var signed = XmlDigSig.Sign( signatureType, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, withOptions == true ? new XmlDigSigOptions() : null );

        Assert.Equal( SignedXml.XmlDsigExcC14NTransformUrl, signed.SelectSingleNode( "//ds:SignedInfo/ds:CanonicalizationMethod/@Algorithm", XmlNs.Manager )!.Value );
        Assert.Equal( SignedXml.XmlDsigExcC14NTransformUrl, signed.SelectSingleNode( "//ds:SignedInfo/ds:Reference[1]/ds:Transforms/ds:Transform[last()]/@Algorithm", XmlNs.Manager )!.Value );

        var isValid = signatureType switch
        {
            SignatureType.Enveloping => XmlDigSig.VerifyEnveloping( signed, b.Certificate ).IsValid,
            SignatureType.Detached => XmlDigSig.VerifyDetached( doc, signed, b.Certificate ),
            _ => XmlDigSig.VerifyAll( signed, b.Certificate ),
        };

        Assert.True( isValid );
    }


    /// <summary />
    private XmlDocument SignEnveloping( Fixture.Bundle b, string xml )
    {
        return XmlDigSig.Sign( SignatureType.Enveloping, Load( xml ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
        } );
    }


    /// <summary />
    private XmlDocument SignEnveloped( Fixture.Bundle b )
    {
        return XmlDigSig.Sign( SignatureType.Enveloped, Load( "<root><data>value</data></root>" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
        } );
    }


    /// <summary />
    private static XmlDocument Load( string xml )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( xml );
        return doc;
    }
}
