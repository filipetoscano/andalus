using Andalus.Cryptography;
using Andalus.Cryptography.Xml;
using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace Andalus.Xml.Ubl.Tests;

/// <summary />
[Collection( nameof( Fixture ) )]
public class UblSignature
{
    private static readonly List<XPathExclusion> Allowed = UblExtensionPlacement.GetXPathExclusions( "Issuer", "Buyer", "Other" );

    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;


    /// <summary />
    public UblSignature( Fixture fixture )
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
    public async Task SignIssuer( KeyType keyType )
    {
        var doc = _f.Load( "MicroDocument.xml" );


        /*
         * 
         */
        var issuer = new UblExtensionPlacement( "Issuer", "9123456" );


        /*
         * 
         */
        var b = _f.Get( keyType );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = SignatureProfile.XadesTs101_903,
            EnvelopedSignaturePlacement = issuer,
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate | KeyInfoPart.SubjectName,
        }, cancellationToken: TestContext.Current.CancellationToken );


        /*
         * 
         */
        bool isValid = XmlDigSig.VerifyAll( signed, Allowed );

        Assert.True( isValid );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaSecp256k1, KeyType.EcdsaP256 )]
    [InlineData( KeyType.Rsa2048, KeyType.Rsa4096 )]
    public async Task DoubleSignature( KeyType issuer, KeyType buyer )
    {
        var doc = _f.Load( "MicroDocument.xml" );


        /*
         * 
         */
        var placement1 = new UblExtensionPlacement( "Issuer", "9123456" );
        var placement2 = new UblExtensionPlacement( "Buyer", "9999999" );

        var b1 = _f.Get( issuer );
        var b2 = _f.Get( buyer );


        /*
         * 
         */
        var signedByIssuer = await XmlDigSig.SignAsync( SignatureType.Enveloped, doc, _cp, b1.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = SignatureProfile.XadesTs101_903,
            EnvelopedSignaturePlacement = placement1,
            Certificate = b1.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate | KeyInfoPart.SubjectName,
        }, cancellationToken: TestContext.Current.CancellationToken );

        if ( XmlDigSig.VerifyAll( signedByIssuer, Allowed ) == false )
            throw new InvalidOperationException( "Signature must be valid after signing" );


        /*
         * 
         */
        var signedByBuyer = await XmlDigSig.SignAsync( SignatureType.Enveloped, signedByIssuer, _cp, b2.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = SignatureProfile.XadesTs101_903,
            EnvelopedSignaturePlacement = placement2,
            Certificate = b2.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate | KeyInfoPart.SubjectName,
        }, cancellationToken: TestContext.Current.CancellationToken );


        /*
         * 
         */
        bool isValid = XmlDigSig.VerifyAll( signedByBuyer, Allowed );

        Assert.True( isValid );
    }


    /// <summary>
    /// Only signatures with the roles which the caller accepts are valid.
    /// </summary>
    [Fact]
    public async Task RoleMustBeAllowed()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, _f.Load( "MicroDocument.xml" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            EnvelopedSignaturePlacement = new UblExtensionPlacement( "Buyer" ),
            Certificate = b.Certificate,
        }, cancellationToken: TestContext.Current.CancellationToken );

        Assert.True( XmlDigSig.Verify( signed, b.Certificate, UblExtensionPlacement.GetXPathExclusions( "Buyer" ) ).IsValid );

        foreach ( var allowed in new[] { null, UblExtensionPlacement.GetXPathExclusions( "Issuer" ) } )
        {
            var result = Assert.Single( XmlDigSig.Verify( signed, b.Certificate, allowed ).Signatures );
            Assert.False( result.IsValid );
            Assert.Contains( "XPath transform which is not allowed", result.Error );
        }
    }


    /// <summary>
    /// Text added after a comment, or in a CDATA section, is signed content too.
    /// </summary>
    [Theory]
    [InlineData( "Testing<!-- --> more" )]
    [InlineData( "Testing<![CDATA[ more]]>" )]
    public async Task AddedTextIsNotValid( string text )
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, _f.Load( "MicroDocument.xml" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = SignatureProfile.XadesTs101_903,
            EnvelopedSignaturePlacement = new UblExtensionPlacement( "Issuer", "9123456" ),
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
        }, cancellationToken: TestContext.Current.CancellationToken );

        Assert.True( XmlDigSig.Verify( signed, b.Certificate, Allowed ).IsValid );

        signed.GetElementsByTagName( "UUID", UblNs.BasicUrn )[ 0 ]!.InnerXml = text;

        Assert.False( XmlDigSig.Verify( signed, b.Certificate, Allowed ).IsValid );
        Assert.False( XmlDigSig.VerifyAll( signed, Allowed ) );
    }


    /// <summary>
    /// Each signature leaves out the extensions and <c>cac:Signature</c> of other
    /// signatures, so anyone can add one: it must not be in the signed document.
    /// </summary>
    [Fact]
    public async Task ContentAddedAsOtherSignatureIsNotInSignedDocument()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, _f.Load( "MicroDocument.xml" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = SignatureProfile.XadesTs101_903,
            EnvelopedSignaturePlacement = new UblExtensionPlacement( "Issuer", "9123456" ),
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
        }, cancellationToken: TestContext.Current.CancellationToken );

        var extension = signed.CreateElement( "UBLExtension", UblNs.ExtensionUrn );
        extension.InnerXml = $"<r:ReferencedSignatureID xmlns:r='{UblNs.SignatureBasicUrn}'>other</r:ReferencedSignatureID><fake />";
        signed.GetElementsByTagName( "UBLExtensions", UblNs.ExtensionUrn )[ 0 ]!.AppendChild( extension );

        var signature = signed.CreateElement( "Signature", UblNs.AggregateUrn );
        signature.InnerXml = $"<b:ID xmlns:b='{UblNs.BasicUrn}'>other</b:ID><fake />";
        signed.DocumentElement!.AppendChild( signature );

        var result = Assert.Single( XmlDigSig.Verify( signed, b.Certificate, Allowed ).Signatures );

        Assert.True( result.IsValid, result.Error );
        Assert.Equal( 2, signed.SelectNodes( "//*[ local-name() = 'fake' ]" )!.Count );

        var content = result.SignedDocument!;
        Assert.Equal( signed.DocumentElement.LocalName, content.DocumentElement!.LocalName );
        Assert.Empty( content.SelectNodes( "//*[ local-name() = 'fake' ]" )! );

        // The signature's own cac:Signature is signed
        Assert.Single( content.GetElementsByTagName( "Signature", UblNs.AggregateUrn ) );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaSecp256k1, KeyType.EcdsaP256, KeyType.EcdsaP384 )]
    [InlineData( KeyType.Rsa2048, KeyType.Rsa3072, KeyType.Rsa4096 )]
    public async Task TripleSignature( KeyType issuer, KeyType buyer, KeyType other )
    {
        var doc = _f.Load( "MicroDocument.xml" );


        /*
         * 
         */
        var placement1 = new UblExtensionPlacement( "Issuer", "9123456" );
        var placement2 = new UblExtensionPlacement( "Buyer", "9999999" );
        var placement3 = new UblExtensionPlacement( "Other", "5555555" );

        var b1 = _f.Get( issuer );
        var b2 = _f.Get( buyer );
        var b3 = _f.Get( other );


        /*
         * 
         */
        var signed1 = await XmlDigSig.SignAsync( SignatureType.Enveloped, doc, _cp, b1.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = SignatureProfile.XadesTs101_903,
            EnvelopedSignaturePlacement = placement1,
            Certificate = b1.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate | KeyInfoPart.SubjectName,
        }, cancellationToken: TestContext.Current.CancellationToken );

        if ( XmlDigSig.VerifyAll( signed1, Allowed ) == false )
            throw new InvalidOperationException( "Signature must be valid after signing #1" );


        /*
         * 
         */
        var signed2 = await XmlDigSig.SignAsync( SignatureType.Enveloped, signed1, _cp, b2.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = SignatureProfile.XadesTs101_903,
            EnvelopedSignaturePlacement = placement2,
            Certificate = b2.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate | KeyInfoPart.SubjectName,
        }, cancellationToken: TestContext.Current.CancellationToken );

        if ( XmlDigSig.VerifyAll( signed2, Allowed ) == false )
            throw new InvalidOperationException( "Signature must be valid after signing #2" );


        /*
         * 
         */
        var signed3 = await XmlDigSig.SignAsync( SignatureType.Enveloped, signed2, _cp, b3.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = SignatureProfile.XadesTs101_903,
            EnvelopedSignaturePlacement = placement3,
            Certificate = b3.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate | KeyInfoPart.SubjectName,
        }, cancellationToken: TestContext.Current.CancellationToken );


        /*
         * 
         */
        bool isValid = XmlDigSig.VerifyAll( signed3, Allowed );

        Assert.True( isValid );
    }


    /// <summary>
    /// Several roles, each signed by either class, and verified by both after each one.
    /// </summary>
    [Theory]
    [InlineData( true, true, true )]
    [InlineData( false, true, false )]
    [InlineData( true, false, true )]
    public async Task Streaming( params bool[] isStreaming )
    {
        string[] roles = [ "Issuer", "Buyer", "Other" ];
        var b = _f.Get( KeyType.EcdsaP256 );
        var xml = _f.Load( "MicroDocument.xml" ).OuterXml;
        var ct = TestContext.Current.CancellationToken;

        for ( var i = 0; i < roles.Length; i++ )
        {
            var placement = new UblExtensionPlacement( roles[ i ], i == 1 ? null : "9123456" );

            if ( isStreaming[ i ] == true )
            {
                var output = new MemoryStream();
                await StreamingXmlDigSig.SignEnvelopedAsync( Stream( xml ), output, _cp, b.KeyReference, HashAlgorithmName.SHA256, new()
                {
                    Profile = SignatureProfile.XadesEn319_132,
                    EnvelopedSignaturePlacement = placement,
                    Certificate = b.Certificate,
                }, ct );

                xml = Encoding.UTF8.GetString( output.ToArray() );
            }
            else
            {
                var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( xml ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new()
                {
                    Profile = SignatureProfile.XadesEn319_132,
                    EnvelopedSignaturePlacement = placement,
                    Certificate = b.Certificate,
                }, ct );

                xml = signed.OuterXml;
            }


            /*
             * 
             */
            var content = new MemoryStream();
            var result = await StreamingXmlDigSig.VerifyAsync( Stream( xml ), b.Certificate, content, Allowed, ct );

            Assert.True( result.IsValid, result.Signatures.FirstOrDefault( x => x.Error != null )?.Error );
            Assert.Equal( i + 1, result.Signatures.Count );
            Assert.True( XmlDigSig.Verify( Load( xml ), b.Certificate, Allowed ).IsValid );
            Assert.Contains( "Testing", Encoding.UTF8.GetString( content.ToArray() ) );

            // All but the document itself is only signed by one, when there are several
            Assert.Equal( i == 0, Encoding.UTF8.GetString( content.ToArray() ).Contains( "cac:Signature", StringComparison.Ordinal ) );

            Assert.False( ( await StreamingXmlDigSig.VerifyAsync( Stream( xml.Replace( "Testing", "Other" ) ), b.Certificate, null, Allowed, ct ) ).IsValid );
            Assert.False( ( await StreamingXmlDigSig.VerifyAsync( Stream( xml ), b.Certificate, null, UblExtensionPlacement.GetXPathExclusions( "Unknown" ), ct ) ).IsValid );
        }


        /*
         * In the places which UBL has for them
         */
        var root = Load( xml ).DocumentElement!;
        Assert.Equal( "UBLExtensions", root.FirstChild!.LocalName );
        Assert.Equal( 3, root.FirstChild.ChildNodes.Count );
        Assert.Equal( 3, root.ChildNodes.OfType<XmlElement>().TakeWhile( x => x.LocalName != "AccountingSupplierParty" ).Count( x => x.LocalName == "Signature" ) );
    }


    /// <summary />
    private static MemoryStream Stream( string xml ) => new( Encoding.UTF8.GetBytes( xml ) );


    /// <summary />
    private static XmlDocument Load( string xml )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( xml );

        return doc;
    }
}
