using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests;

/// <summary />
[Collection( nameof( Fixture ) )]
public class XmlDigSigTests
{
    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;


    /// <summary />
    public XmlDigSigTests( Fixture fixture )
    {
        _f = fixture;
        _cp = fixture.Services.GetRequiredService<ICryptoProvider>();
    }


    /// <summary />
    [Fact]
    public async Task IsSigned()
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( @"<root></root>" );

        Assert.False( XmlDigSig.IsSigned( doc ) );


        /*
         * 
         */
        var b = _f.Get( KeyType.Rsa2048 );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloping, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
        }, cancellationToken: TestContext.Current.CancellationToken );

        Assert.True( XmlDigSig.IsSigned( signed ) );
    }


    /// <summary />
    [Theory]
    [InlineData( SignatureType.Enveloped )]
    [InlineData( SignatureType.Enveloping )]
    [InlineData( SignatureType.Detached )]
    public async Task RequiresPreserveWhitespace( SignatureType signatureType )
    {
        var doc = new XmlDocument() { PreserveWhitespace = false };
        doc.LoadXml( @"<root></root>" );


        /*
         * 
         */
        var b = _f.Get( KeyType.Rsa2048 );

        var ex = await Assert.ThrowsAsync<ArgumentException>( async () =>
        {
            await XmlDigSig.SignAsync( signatureType, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
            {
            }, cancellationToken: TestContext.Current.CancellationToken );
        } );
    }


    /// <summary />
    [Theory]
    [InlineData( XmlCanonicalization.XmlDsigC14NTransform )]
    [InlineData( XmlCanonicalization.XmlDsigC14NWithCommentsTransform )]
    [InlineData( XmlCanonicalization.XmlDsigC14N11Transform )]
    [InlineData( XmlCanonicalization.XmlDsigC14N11WithCommentsTransform )]
    [InlineData( XmlCanonicalization.XmlDsigExcC14NTransform )]
    [InlineData( XmlCanonicalization.XmlDsigExcC14NWithCommentsTransform )]
    public async Task Canonicalization( XmlCanonicalization canonicalization )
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
        var b = _f.Get( KeyType.EcdsaP256 );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloping, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Canonicalization = canonicalization,
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
        }, cancellationToken: TestContext.Current.CancellationToken );


        /*
         * 
         */
        var mgr = new XmlNamespaceManager( new NameTable() );
        mgr.AddNamespace( "ds", "http://www.w3.org/2000/09/xmldsig#" );


        /*
         * 
         */
        var expected = canonicalization.ToAlgorithmUrl();


        /*
         * ds:CanonicalizationMethod
         */
        var canonAttr = (XmlAttribute) signed.SelectSingleNode( " //ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod/@Algorithm ", mgr )!;
        Assert.Equal( expected, canonAttr.Value );


        /*
         * Last transform
         */
        var transformAttr = (XmlAttribute) signed.SelectSingleNode( " //ds:Signature//ds:Transforms/ds:Transform[ last() ]/@Algorithm ", mgr )!;
        Assert.Equal( expected, transformAttr.Value );


        /*
         * 
         */
        bool isValid = XmlDigSig.VerifyEnveloping( signed ).IsValid;

        Assert.True( isValid );
    }


    /// <summary />
    [Theory]
    [InlineData( SignatureType.Enveloped )]
    [InlineData( SignatureType.Enveloping )]
    public async Task ExcludeOk( SignatureType signatureType )
    {
        /*
         * 
         */
        var exclude = new XPathExclusion()
        {
            XPath = "not(ancestor-or-self::extra)",
        };


        /*
         * 
         */
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( @"<root>
    <fill />
</root>" );


        /*
         * 
         */
        var b = _f.Get( KeyType.EcdsaSecp256k1 );

        var signed = await XmlDigSig.SignAsync( signatureType, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
            ReferenceTransforms = new List<Transform>()
            {
                exclude.ToTransform(),
            },
        }, cancellationToken: TestContext.Current.CancellationToken );

        // Failing here?
        var signedOk = VerifyAs( signatureType, signed, exclude );

        if ( signedOk == false )
            throw new InvalidOperationException( $"Expected fresh signature to be valid" );


        /*
         * Adding 'extra' under fill should not cause the signature to break,
         * due to the exclusion added above.
         */
        var fillElem = doc.SelectSingleNode( " //fill " )!;
        fillElem.AppendChild( doc.CreateElement( "extra" ) );
        fillElem.AppendChild( doc.CreateElement( "extra" ) );

        var ok2 = VerifyAs( signatureType, signed, exclude );
        Assert.True( ok2 );
    }


    /// <summary />
    [Theory]
    [InlineData( SignatureType.Enveloped )]
    [InlineData( SignatureType.Enveloping )]
    public async Task ExcludeWithNamespaceOk( SignatureType signatureType )
    {
        /*
         * 
         */
        var exclude = new XPathExclusion()
        {
            XPath = "not(ancestor-or-self::xt:extra)",
            Namespaces = new()
            {
                { "xt", "urn:extra" }
            },
        };


        /*
         * 
         */
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( @"<root>
    <fill />
</root>" );


        /*
         * 
         */
        var b = _f.Get( KeyType.EcdsaSecp256k1 );

        var signed = await XmlDigSig.SignAsync( signatureType, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
            ReferenceTransforms = new List<Transform>()
            {
                exclude.ToTransform(),
            },
        }, cancellationToken: TestContext.Current.CancellationToken );

        // Failing here?
        var signedOk = VerifyAs( signatureType, signed, exclude );

        if ( signedOk == false )
            throw new InvalidOperationException( $"Expected fresh signature to be valid" );


        /*
         * Adding 'extra' under fill should not cause the signature to break,
         * due to the exclusion added above.
         */
        var fillElem = doc.SelectSingleNode( " //fill " )!;
        fillElem.AppendChild( doc.CreateElement( "extra", "urn:extra" ) );
        fillElem.AppendChild( doc.CreateElement( "extra", "urn:extra" ) );

        var ok2 = VerifyAs( signatureType, signed, exclude );
        Assert.True( ok2 );
    }

    /// <summary>
    /// A signature made with another key, which embeds its own certificate,
    /// must not verify when the caller supplies the trusted certificate.
    /// </summary>
    [Fact]
    public async Task VerifyRejectsEmbeddedCertificateWhenTrustedCertificateGiven()
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( @"<root><data /></root>" );

        var attacker = _f.Get( KeyType.Rsa2048 );
        var trusted = _f.Get( KeyType.Rsa3072 );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, doc, _cp, attacker.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = attacker.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
        }, cancellationToken: TestContext.Current.CancellationToken );

        Assert.True( XmlDigSig.Verify( signed ).IsValid );
        Assert.True( XmlDigSig.Verify( signed, attacker.Certificate ).IsValid );
        Assert.False( XmlDigSig.Verify( signed, trusted.Certificate ).IsValid );
    }


    /// <summary />
    [Fact]
    public void VerifyUnsignedDocumentIsNotValid()
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( @"<root><data /></root>" );

        var result = XmlDigSig.Verify( doc );

        Assert.False( result.HasSignatures );
        Assert.False( result.IsValid );
    }


    /// <summary>
    /// Enveloping signatures sign their own ds:Object, not the document.
    /// </summary>
    private static bool VerifyAs( SignatureType signatureType, XmlDocument signed, XPathExclusion allowed )
    {
        return signatureType == SignatureType.Enveloping
            ? XmlDigSig.VerifyEnveloping( signed, allowedXPaths: [ allowed ] ).IsValid
            : XmlDigSig.VerifyAll( signed, [ allowed ] );
    }
}
