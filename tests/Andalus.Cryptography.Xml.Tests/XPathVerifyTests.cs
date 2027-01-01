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

    private static readonly XPathExclusion[] Allowed =
    [
        Exclude( "not( ancestor-or-self::ds:Signature )" ),
        Exclude( "not( ancestor-or-self::excluded )" ),
    ];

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
            var result = Assert.Single( XmlDigSig.Verify( Load( signed ), b.Certificate, Allowed ).Signatures );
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

        var result = Assert.Single( XmlDigSig.Verify( Load( signed ), allowedXPaths: Allowed ).Signatures );
        Assert.True( result.IsValid, result.Error );
        Assert.Equal( Xml, result.SignedDocument!.OuterXml );

        // The references are part of what is signed
        Assert.False( XmlDigSig.Verify( Load( Replace( signed, "ancestor-or-self::ds:Signature", "ancestor-or-self::excluded" ) ), allowedXPaths: Allowed ).IsValid );
        Assert.False( XmlDigSig.Verify( Load( Replace( signed, "<total>100", "<total>200" ) ), allowedXPaths: Allowed ).IsValid );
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

        Assert.False( XmlDigSig.Verify( Load( signed ), allowedXPaths: Allowed ).IsValid );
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

        Assert.True( XmlDigSig.Verify( Load( signed ), allowedXPaths: Allowed ).IsValid );
        Assert.False( XmlDigSig.Verify( Load( Replace( signed, from, to ) ), allowedXPaths: Allowed ).IsValid );
    }


    /// <summary>
    /// No XPath is allowed unless the caller says so, for every kind of signature.
    /// </summary>
    [Theory]
    [InlineData( SignatureType.Enveloped )]
    [InlineData( SignatureType.Enveloping )]
    [InlineData( SignatureType.Detached )]
    public async Task XPathMustBeAllowed( SignatureType type )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = Load( await SignAsync( b, type, SignatureProfile.XmlDigSig, Xml ) );

        foreach ( var allowed in new XPathExclusion[]?[] { null, [], [ Exclude( "not( ancestor-or-self::other )" ) ] } )
        {
            if ( type == SignatureType.Detached )
            {
                Assert.False( XmlDigSig.VerifyDetached( Load( Xml ), signed, allowed ) );
                Assert.False( XmlDigSig.VerifyDetached( Load( Xml ), signed, b.Certificate, allowed ) );
                continue;
            }

            var result = type == SignatureType.Enveloping
                ? XmlDigSig.VerifyEnveloping( signed, b.Certificate, allowed )
                : XmlDigSig.Verify( signed, b.Certificate, allowed );

            var signature = Assert.Single( result.Signatures );
            Assert.False( result.IsValid );
            Assert.False( signature.IsValid );
            Assert.Contains( "XPath transform which is not allowed: not( ancestor-or-self::", signature.Error );
            Assert.Null( signature.Certificate );
            Assert.Null( signature.SignedDocument );
            Assert.Null( signature.SignedObject );
        }

        if ( type == SignatureType.Enveloped )
        {
            Assert.False( XmlDigSig.VerifyAll( signed ) );
            Assert.False( XmlDigSig.VerifyAll( signed, b.Certificate ) );
            Assert.True( XmlDigSig.VerifyAll( signed, Allowed ) );
            Assert.True( XmlDigSig.VerifyAll( signed, b.Certificate, Allowed ) );
        }
    }


    /// <summary>
    /// Every XPath of a signature must be allowed, not only one of them.
    /// </summary>
    [Fact]
    public async Task EveryXPathMustBeAllowed()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var first = Exclude( "not( ancestor-or-self::ds:Signature )" );
        var second = Exclude( "not( ancestor-or-self::total )" );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( Xml ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b.Certificate,
            ReferenceTransforms = [ first.ToTransform(), second.ToTransform() ],
        }, cancellationToken: TestContext.Current.CancellationToken );

        Assert.False( XmlDigSig.Verify( signed, b.Certificate, [ first ] ).IsValid );
        Assert.False( XmlDigSig.Verify( signed, b.Certificate, [ second ] ).IsValid );
        Assert.True( XmlDigSig.Verify( signed, b.Certificate, [ second, first ] ).IsValid );
    }


    /// <summary>
    /// Expressions are the same when their names are, whatever the prefixes: a
    /// prefix by itself means nothing.
    /// </summary>
    [Theory]
    [InlineData( "not(ancestor-or-self::sig:Signature)", "sig", XmlNs.DigSig, true )]
    [InlineData( " not ( ancestor-or-self :: sig:Signature )\n", "sig", XmlNs.DigSig, true )]
    [InlineData( "not( ancestor-or-self::ds:Signature )", "ds", "urn:other", false )]
    [InlineData( "not( ancestor-or-self::sig:Signature )", "sig", "urn:other", false )]
    [InlineData( "not( ancestor-or-self::Signature )", "ds", XmlNs.DigSig, false )]
    [InlineData( "not( ancestor-or-self::ds:signature )", "ds", XmlNs.DigSig, false )]
    [InlineData( "not( ancestor-or-self::ds:* )", "ds", XmlNs.DigSig, false )]
    [InlineData( "not( ancestor-or-self::ds:Signature ) and true()", "ds", XmlNs.DigSig, false )]
    [InlineData( "not( ancestor::ds:Signature )", "ds", XmlNs.DigSig, false )]
    public async Task AllowedXPathIsComparedByNamespace( string xpath, string prefix, string ns, bool isAllowed )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = Load( await SignAsync( b, SignatureType.Enveloped, SignatureProfile.XmlDigSig, Xml ) );

        Assert.Equal( isAllowed, XmlDigSig.Verify( signed, b.Certificate, [ Exclude( xpath, prefix, ns ) ] ).IsValid );
    }


    /// <summary>
    /// The document, the signature's XPath and the validating code can each have
    /// their own prefix for the same namespace.
    /// </summary>
    [Theory]
    [InlineData( "<x:root xmlns:x='urn:xx'><x:signed>1</x:signed><x:unsigned>2</x:unsigned></x:root>", "x" )]
    [InlineData( "<x:root xmlns:x='urn:xx'><x:signed>1</x:signed><x:unsigned>2</x:unsigned></x:root>", "s" )]
    [InlineData( "<root xmlns='urn:xx'><signed>1</signed><unsigned>2</unsigned></root>", "s" )]
    [InlineData( "<ns:root xmlns:ns='urn:other' xmlns:x='urn:xx'><x:signed>1</x:signed><x:unsigned>2</x:unsigned></ns:root>", "x" )]
    public async Task DocumentCanUseOtherPrefixes( string xml, string signedPrefix )
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        var doc = await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( xml ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b.Certificate,
            ReferenceTransforms = [ Exclude( $"not( ancestor-or-self::{signedPrefix}:unsigned )", signedPrefix, "urn:xx" ).ToTransform() ],
        }, cancellationToken: TestContext.Current.CancellationToken );

        var signed = doc.OuterXml;
        XPathExclusion[] allowed =
        [
            new XPathExclusion()
            {
                XPath = "not( ancestor-or-self::ns:unsigned )",
                Namespaces = new() { { "ns", "urn:xx" } },
            },
        ];

        var result = Assert.Single( XmlDigSig.Verify( Load( signed ), b.Certificate, allowed ).Signatures );
        Assert.True( result.IsValid, result.Error );
        Assert.Single( result.SignedDocument!.GetElementsByTagName( "signed", "urn:xx" ) );
        Assert.Empty( result.SignedDocument.GetElementsByTagName( "unsigned", "urn:xx" ) );

        // Only what the XPath leaves out can change
        Assert.True( XmlDigSig.Verify( Load( Replace( signed, "unsigned>2<", "unsigned>3<" ) ), b.Certificate, allowed ).IsValid );
        Assert.False( XmlDigSig.Verify( Load( Replace( signed, "signed>1<", "signed>3<" ) ), b.Certificate, allowed ).IsValid );

        // The same prefix and name, in another namespace
        Assert.False( XmlDigSig.Verify( Load( signed ), b.Certificate, [ Exclude( "not( ancestor-or-self::ns:unsigned )", "ns", "urn:other" ) ] ).IsValid );
    }


    /// <summary>
    /// Other software often declares the prefix on <c>ds:Signature</c>, and not on
    /// the XPath element. What it is there is not always signed, so an expression
    /// must still be allowed by its namespace.
    /// </summary>
    [Fact]
    public void PrefixCanBeDeclaredOnAnAncestor()
    {
        using var rsa = RSA.Create( 2048 );
        var doc = Load( SignWithDotNet( rsa, Xml, indent: true ) );
        var xpath = (XmlElement) doc.SelectSingleNode( "//ds:XPath", XmlNs.CreateManager() )!;

        Assert.Equal( XmlNs.DigSig, xpath.GetAttribute( "xmlns:ds" ) );
        xpath.RemoveAttribute( "xmlns:ds" );
        var signed = doc.OuterXml;
        Assert.Contains( "<ds:XPath>", signed );

        var result = Assert.Single( XmlDigSig.Verify( Load( signed ), allowedXPaths: Allowed ).Signatures );
        Assert.True( result.IsValid, result.Error );
        Assert.Equal( Xml, result.SignedDocument!.OuterXml );

        // Allowed under another prefix
        Assert.True( XmlDigSig.Verify( Load( signed ), null, [ Exclude( "not(ancestor-or-self::sig:Signature)", "sig" ) ] ).IsValid );

        // Tampered, or not allowed
        Assert.False( XmlDigSig.Verify( Load( Replace( signed, "<total>100", "<total>100<!-- -->0" ) ), allowedXPaths: Allowed ).IsValid );
        Assert.False( XmlDigSig.Verify( Load( signed ) ).IsValid );
        Assert.False( XmlDigSig.Verify( Load( Replace( signed, "<ds:XPath>", "<ds:XPath xmlns:ds='http://www.w3.org/2000/09/xmldsig#' xmlns:z='urn:z'>z:" ) ), allowedXPaths: Allowed ).IsValid );
    }


    /// <summary>
    /// Literals are compared as they are: a prefix in one is only text.
    /// </summary>
    [Theory]
    [InlineData( "not( self::a:x[ @id = 'a:x  y' ] )", "not( self::b:x[ @id = \"a:x  y\" ] )", true )]
    [InlineData( "not( self::a:x[ @id = 'a:x  y' ] )", "not( self::b:x[ @id = 'b:x  y' ] )", false )]
    [InlineData( "not( self::a:x[ @id = 'a:x  y' ] )", "not( self::b:x[ @id = 'a:x y' ] )", false )]
    [InlineData( "not( self::a:*[ @a:n != 1.5 ] )", "not(self::b:*[@b:n!=1.5])", true )]
    [InlineData( "not( self::a:x[ 2 - 1 ] )", "not( self::b:x[ 2 -1 ] )", true )]
    [InlineData( "not( self::x-1 )", "not( self::x - 1 )", false )]
    [InlineData( "not( self::a:x/.. )", "not( self::b:x/. )", false )]
    public async Task AllowedXPathKeepsLiterals( string signedXPath, string allowedXPath, bool isAllowed )
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( Xml ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b.Certificate,
            ReferenceTransforms = [ Exclude( signedXPath, "a", "urn:a" ).ToTransform() ],
        }, cancellationToken: TestContext.Current.CancellationToken );

        Assert.Equal( isAllowed, XmlDigSig.Verify( signed, b.Certificate, [ Exclude( allowedXPath, "b", "urn:a" ) ] ).IsValid );
    }


    /// <summary />
    [Theory]
    [InlineData( "not( self::unknown:x )" )]
    [InlineData( "not( self::x[ . = 'open ] )" )]
    [InlineData( "not( self::x ; )" )]
    [InlineData( "self::ds:" )]
    [InlineData( "" )]
    public void InvalidAllowedXPathIsRejected( string xpath )
    {
        var doc = Load( Xml );

        Assert.Throws<ArgumentException>( () => XmlDigSig.Verify( doc, null, [ Exclude( xpath ) ] ) );
        Assert.Throws<ArgumentException>( () => XmlDigSig.VerifyEnveloping( doc, null, [ Exclude( xpath ) ] ) );
        Assert.Throws<ArgumentException>( () => XmlDigSig.VerifyDetached( doc, doc, [ Exclude( xpath ) ] ) );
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
            SignatureType.Enveloping => XmlDigSig.VerifyEnveloping( Load( signed ), certificate, Allowed ).IsValid,
            SignatureType.Detached => certificate != null
                ? XmlDigSig.VerifyDetached( Load( xml ), Load( signed ), certificate, Allowed )
                : XmlDigSig.VerifyDetached( Load( xml ), Load( signed ), Allowed ),
            _ => XmlDigSig.Verify( Load( signed ), certificate, Allowed ).IsValid,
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
    private static XmlDsigXPathTransform XPath( string xpath ) => Exclude( xpath ).ToTransform();


    /// <summary />
    private static XPathExclusion Exclude( string xpath, string prefix = "ds", string ns = XmlNs.DigSig )
    {
        return new XPathExclusion() { XPath = xpath, Namespaces = new() { { prefix, ns } } };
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
