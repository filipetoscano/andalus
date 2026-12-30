using Andalus.Cryptography.Xml.Placements;
using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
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
