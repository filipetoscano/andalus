using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests;

/// <summary />
[Collection( nameof( Fixture ) )]
public class EnvelopingTests
{
    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;


    /// <summary />
    public EnvelopingTests( Fixture fixture )
    {
        _f = fixture;
        _cp = fixture.Services.GetRequiredService<ICryptoProvider>();
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaSecp256k1 )]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.EcdsaP384 )]
    [InlineData( KeyType.EcdsaP521 )]
    [InlineData( KeyType.Rsa2048 )]
    [InlineData( KeyType.Rsa3072 )]
    [InlineData( KeyType.Rsa4096 )]
    public async Task Ok( KeyType keyType )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( @"<root>
    <another />
    <bites>
        <the />
        <dust />
    </bites>
</root>" );


        /*
         * 
         */
        var b = _f.Get( keyType );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloping, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate | KeyInfoPart.Issuer,
        }, cancellationToken: TestContext.Current.CancellationToken );


        /*
         * 
         */
        var result = XmlDigSig.VerifyEnveloping( signed, b.Certificate );

        Assert.True( result.IsValid );
        Assert.Equal( "root", Content( result ).LocalName );
        Assert.Equal( b.Certificate, Assert.Single( result.Signatures ).Certificate );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaSecp256k1, KeyType.EcdsaP256 )]
    public async Task DoubleSignature( KeyType key1, KeyType key2 )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( @"<root>
    <another />
    <bites>
        <the />
        <dust />
    </bites>
</root>" );


        /*
         * 
         */
        var b1 = _f.Get( key1 );
        var b2 = _f.Get( key2 );

        var first = await XmlDigSig.SignAsync( SignatureType.Enveloping, doc, _cp, b1.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b1.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
        }, cancellationToken: TestContext.Current.CancellationToken );

        var second = await XmlDigSig.SignAsync( SignatureType.Enveloping, first, _cp, b2.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b2.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
        }, cancellationToken: TestContext.Current.CancellationToken );


        /*
         * 
         */
        var outer = XmlDigSig.VerifyEnveloping( second, b2.Certificate );
        Assert.True( outer.IsValid );


        /*
         * The first signature is the content signed by the second
         */
        var inner = new XmlDocument() { PreserveWhitespace = true };
        inner.AppendChild( inner.ImportNode( Content( outer ), true ) );

        var result = XmlDigSig.VerifyEnveloping( inner, b1.Certificate );
        Assert.True( result.IsValid );
        Assert.Equal( "root", Content( result ).LocalName );
    }


    /// <summary>
    /// First element in the signed ds:Object.
    /// </summary>
    private static XmlElement Content( VerifyResult result )
    {
        var obj = Assert.Single( result.Signatures ).SignedObject;
        Assert.NotNull( obj );

        return obj.ChildNodes.OfType<XmlElement>().First();
    }
}
