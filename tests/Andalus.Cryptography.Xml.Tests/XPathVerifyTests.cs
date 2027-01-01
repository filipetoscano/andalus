using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests;

/// <summary>
/// Verification of signatures with an XPath transform: .NET's own leaves out the
/// text after a comment or next to a CDATA section, which anyone could then add.
/// </summary>
[Collection( nameof( Fixture ) )]
public class XPathVerifyTests
{
    private const string Xml = "<invoice><total>100</total><note>text</note></invoice>";

    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;


    /// <summary />
    public XPathVerifyTests( Fixture fixture )
    {
        _f = fixture;
        _cp = fixture.Services.GetRequiredService<ICryptoProvider>();
    }


    /// <summary />
    public static TheoryData<SignatureType, SignatureProfile, string, string> Tampering()
    {
        var data = new TheoryData<SignatureType, SignatureProfile, string, string>();

        string[][] changes =
        [
            [ "<total>100</total>", "<total>100<!-- -->000</total>" ],
            [ "<total>100</total>", "<total>100<![CDATA[000]]></total>" ],
            [ "<total>100</total>", "<total><![CDATA[100]]>000</total>" ],
            [ "<total>100</total>", "<total>100<!-- --><![CDATA[0]]><!-- -->00</total>" ],
            [ "</total><note>", "</total><!-- -->added<note>" ],
            [ "<total>100</total>", "<total>100000</total>" ],
            [ "<total>100</total>", "<total>100<x /></total>" ],
            [ "<total>", "<total currency='EUR'>" ],
            [ "<total>", "<total xmlns='urn:other'>" ],
        ];

        foreach ( var type in Enum.GetValues<SignatureType>() )
        {
            foreach ( var change in changes )
            {
                data.Add( type, SignatureProfile.XmlDigSig, change[ 0 ], change[ 1 ] );
                data.Add( type, SignatureProfile.XadesEn319_132, change[ 0 ], change[ 1 ] );
            }
        }

        return data;
    }


    /// <summary />
    [Theory]
    [MemberData( nameof( Tampering ) )]
    public async Task TamperedTextIsNotValid( SignatureType type, SignatureProfile profile, string from, string to )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignAsync( b, type, profile, Xml );

        foreach ( var certificate in new[] { b.Certificate, null } )
        {
            Assert.True( Verify( type, Xml, signed, certificate ) );

            if ( type == SignatureType.Detached )
                Assert.False( Verify( type, Replace( Xml, from, to ), signed, certificate ) );
            else
                Assert.False( Verify( type, Xml, Replace( signed, from, to ), certificate ) );
        }
    }


    /// <summary>
    /// A document which has such text when it is signed: all of it is signed.
    /// </summary>
    [Theory]
    [InlineData( SignatureType.Enveloped )]
    [InlineData( SignatureType.Enveloping )]
    [InlineData( SignatureType.Detached )]
    public async Task TextInSeveralNodesIsSigned( SignatureType type )
    {
        const string xml = "<invoice><total>1<!-- c -->2<![CDATA[3]]>4</total></invoice>";

        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignAsync( b, type, SignatureProfile.XmlDigSig, xml );

        Assert.True( Verify( type, xml, signed, b.Certificate ) );

        foreach ( var (from, to) in new[] { (">1<", ">9<"), (">2<", ">9<"), ("[3]", "[9]"), (">4<", ">9<") } )
        {
            if ( type == SignatureType.Detached )
                Assert.False( Verify( type, Replace( xml, from, to ), signed, b.Certificate ) );
            else
                Assert.False( Verify( type, xml, Replace( signed, from, to ), b.Certificate ) );
        }

        if ( type == SignatureType.Enveloped )
        {
            var result = Assert.Single( XmlDigSig.Verify( Load( signed ), b.Certificate ).Signatures );
            Assert.Equal( "<invoice><total>1234</total></invoice>", result.SignedDocument!.OuterXml );
        }
    }


    /// <summary>
    /// Signatures made by other software, here .NET itself, whose <c>ds:SignedInfo</c>
    /// is not written the way <see cref="SignedXml" /> would: it must be checked as
    /// it is.
    /// </summary>
    [Fact]
    public void SignatureOfOtherSoftwareIsValid()
    {
        using var rsa = RSA.Create( 2048 );
        var signed = SignWithDotNet( rsa, Xml, indent: true );

        Assert.Contains( "<ds:SignedInfo>\n", signed );

        var result = Assert.Single( XmlDigSig.Verify( Load( signed ) ).Signatures );
        Assert.True( result.IsValid, result.Error );
        Assert.Equal( Xml, result.SignedDocument!.OuterXml );

        // The references are part of what is signed
        Assert.False( XmlDigSig.Verify( Load( Replace( signed, "ancestor-or-self::ds:Signature", "ancestor-or-self::total" ) ) ).IsValid );
        Assert.False( XmlDigSig.Verify( Load( Replace( signed, "<total>100", "<total>200" ) ) ).IsValid );
    }


    /// <summary>
    /// .NET signs only part of such text: accepting its signature would be to
    /// accept that the rest was added by someone else.
    /// </summary>
    [Fact]
    public void SignatureOverPartOfTextIsNotValid()
    {
        using var rsa = RSA.Create( 2048 );
        var signed = SignWithDotNet( rsa, "<invoice><total>100<!-- -->000</total></invoice>", indent: false );

        Assert.False( XmlDigSig.Verify( Load( signed ) ).IsValid );
    }


    /// <summary>
    /// The digest of a reference with an XPath transform is checked apart from
    /// those without one: each must be.
    /// </summary>
    [Theory]
    [InlineData( "<total>100", "<total>200" )]
    [InlineData( ">object<", ">other<" )]
    public void EveryReferenceIsChecked( string from, string to )
    {
        using var rsa = RSA.Create( 2048 );
        var signed = SignWithDotNet( rsa, Xml, indent: false, withObject: true );

        Assert.True( XmlDigSig.Verify( Load( signed ) ).IsValid );
        Assert.False( XmlDigSig.Verify( Load( Replace( signed, from, to ) ) ).IsValid );
    }


    /// <summary />
    private async Task<string> SignAsync( Fixture.Bundle b, SignatureType type, SignatureProfile profile, string xml )
    {
        var signed = await XmlDigSig.SignAsync( type, Load( xml ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = profile,
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,

            // An enveloping signature's content is within it
            ReferenceTransforms = [ XPath( type == SignatureType.Enveloping ? "not( ancestor-or-self::excluded )" : "not( ancestor-or-self::ds:Signature )" ) ],
        }, cancellationToken: TestContext.Current.CancellationToken );

        return signed.OuterXml;
    }


    /// <summary />
    private static bool Verify( SignatureType type, string xml, string signed, X509Certificate2? certificate )
    {
        return type switch
        {
            SignatureType.Enveloping => XmlDigSig.VerifyEnveloping( Load( signed ), certificate ).IsValid,
            SignatureType.Detached => certificate != null
                ? XmlDigSig.VerifyDetached( Load( xml ), Load( signed ), certificate )
                : XmlDigSig.VerifyDetached( Load( xml ), Load( signed ) ),
            _ => XmlDigSig.Verify( Load( signed ), certificate ).IsValid,
        };
    }


    /// <summary>
    /// Signs with <see cref="SignedXml" />, and .NET's own XPath transform.
    /// </summary>
    /// <param name="key">Signing key, which is put in the key info.</param>
    /// <param name="xml">Document to sign.</param>
    /// <param name="indent">Whether to sign a <c>ds:SignedInfo</c> with whitespace and a prefix.</param>
    /// <param name="withObject">Whether to also sign a <c>ds:Object</c>, without an XPath transform.</param>
    private static string SignWithDotNet( RSA key, string xml, bool indent, bool withObject = false )
    {
        var doc = Load( xml );
        var signedXml = new SignedXml( doc ) { SigningKey = key };
        signedXml.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signedXml.KeyInfo.AddClause( new RSAKeyValue( key ) );

        var reference = new Reference( "" );
        reference.AddTransform( new XmlDsigEnvelopedSignatureTransform() );
        reference.AddTransform( XPath( "not( ancestor-or-self::ds:Signature )" ) );
        reference.AddTransform( new XmlDsigExcC14NTransform() );
        signedXml.AddReference( reference );

        if ( withObject == true )
        {
            signedXml.AddObject( new DataObject( "object-id", "", "", Load( "<data>object</data>" ).DocumentElement! ) );

            var objectReference = new Reference( "#object-id" );
            objectReference.AddTransform( new XmlDsigExcC14NTransform() );
            signedXml.AddReference( objectReference );
        }

        signedXml.ComputeSignature();
        doc.DocumentElement!.AppendChild( doc.ImportNode( signedXml.GetXml(), true ) );

        if ( indent == false )
            return doc.OuterXml;


        /*
         * Write ds:SignedInfo in another way, and sign that.
         */
        var ns = XmlNs.CreateManager();
        var signature = (XmlElement) doc.SelectSingleNode( "//ds:Signature", ns )!;

        foreach ( XmlElement element in signature.SelectNodes( "descendant-or-self::*", ns )! )
            element.Prefix = "ds";

        var signedInfo = signature.SelectSingleNode( "ds:SignedInfo", ns )!;

        foreach ( var child in signedInfo.ChildNodes.Cast<XmlNode>().ToList() )
            signedInfo.InsertBefore( doc.CreateWhitespace( "\n  " ), child );

        var copy = Load( signedInfo.OuterXml );
        var c14n = new XmlDsigExcC14NTransform();
        c14n.LoadInput( copy );

        var value = key.SignData( (Stream) c14n.GetOutput( typeof( Stream ) ), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1 );
        signature.SelectSingleNode( "ds:SignatureValue", ns )!.InnerText = Convert.ToBase64String( value );

        return doc.OuterXml;
    }


    /// <summary />
    private static XmlDsigXPathTransform XPath( string xpath )
    {
        return new XPathExclusion() { XPath = xpath, Namespaces = new() { { "ds", XmlNs.DigSig } } }.ToTransform();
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
