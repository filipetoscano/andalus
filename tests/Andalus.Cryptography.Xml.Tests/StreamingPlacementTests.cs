using Andalus.Cryptography.Xml.Placements;
using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests;

/// <summary>
/// XPath transforms, and where enveloped signatures go, in <see cref="StreamingXmlDigSig" />.
/// </summary>
[Collection( nameof( Fixture ) )]
public class StreamingPlacementTests
{
    private const string Xml = """
        <?xml version="1.0"?><!-- before -->
        <r xmlns="urn:d" xmlns:p="urn:p" xmlns:unused="urn:u" xml:lang="pt">
          <p:item><id>1</id></p:item><p:item><id>2</id>text<![CDATA[ more]]></p:item><!-- c --><total>100</total><empty/>
        </r>
        """;

    private static readonly XPathExclusion[] Exclusions =
    [
        XPathExclusion.From( "not( ancestor-or-self::p:item[ d:id != '1' ] )", ("p", "urn:p"), ("d", "urn:d") ),
        XPathExclusion.From( "not( ancestor-or-self::x:note )", ("x", "urn:d") ),
    ];

    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;


    /// <summary />
    public StreamingPlacementTests( Fixture fixture )
    {
        _f = fixture;
        _cp = fixture.Services.GetRequiredService<ICryptoProvider>();
    }


    /// <summary>
    /// What an XPath transform leaves out can change; all else cannot.
    /// </summary>
    [Theory]
    [InlineData( XmlCanonicalization.XmlDsigExcC14NTransform, SignatureProfile.XmlDigSig )]
    [InlineData( XmlCanonicalization.XmlDsigExcC14NTransform, SignatureProfile.XadesEn319_132 )]
    [InlineData( XmlCanonicalization.XmlDsigC14NTransform, SignatureProfile.XadesEn319_132 )]
    [InlineData( XmlCanonicalization.XmlDsigC14N11Transform, SignatureProfile.XmlDigSig )]
    public async Task XPathTransforms( XmlCanonicalization canonicalization, SignatureProfile profile )
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        // XmlDigSig does not follow the standard with xml:lang
        var xml = Xml.Replace( " xml:lang=\"pt\"", "" );

        var streamed = await SignAsync( xml, new()
        {
            Canonicalization = canonicalization,
            Profile = profile,
            Certificate = b.Certificate,
            XPathExclusions = Exclusions,
        } );

        var other = await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( xml ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Canonicalization = canonicalization,
            Profile = profile,
            Certificate = b.Certificate,
            ReferenceTransforms = [ .. Exclusions.Select( x => x.ToTransform() ) ],
        }, Ct );

        (string From, string To, bool IsValid)[] changes =
        [
            ("<total>", "<total>", true),
            ("text<", "other<", true),
            ("<id>2</id>", "<id>3</id><any/>", true),
            ("<total>", "<note>added</note><total>", true),
            ("<total>", "<p:item><id>1</id><id>3</id></p:item><total>", true),
            ("<id>2</id>", "<id>1</id>", false),
            ("<id>1</id>", "<id>1</id><any/>", false),
            ("<total>", "<p:item>no id</p:item><total>", false),
            ("<total>", "<p:item><any><id>3</id></any></p:item><total>", false),
            ("100", "200", false),
        ];

        foreach ( var signed in new[] { streamed, other.OuterXml } )
        {
            foreach ( var (from, to, isValid) in changes )
            {
                var changed = signed.Replace( from, to );
                Assert.Contains( to, changed );

                var result = await StreamingXmlDigSig.VerifyAsync( Stream( changed ), b.Certificate, allowedXPaths: Exclusions, cancellationToken: Ct );

                Assert.Equal( isValid, result.IsValid );
                Assert.Null( result.Signatures[ 0 ].Error );
                Assert.Equal( isValid, XmlDigSig.Verify( Load( changed ), b.Certificate, Exclusions ).IsValid );
            }


            foreach ( var allowed in new[] { null, Exclusions[ ..1 ] } )
            {
                var result = await StreamingXmlDigSig.VerifyAsync( Stream( signed ), b.Certificate, allowedXPaths: allowed, cancellationToken: Ct );

                Assert.False( result.IsValid );
                Assert.Contains( "XPath transform which is not allowed", result.Signatures[ 0 ].Error );
            }
        }
    }


    /// <summary />
    [Fact]
    public async Task DetachedXPathTransforms()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var xml = Xml.Replace( " xml:lang=\"pt\"", "" );

        var output = new MemoryStream();
        await StreamingXmlDigSig.SignDetachedAsync( Stream( xml ), output, _cp, b.KeyReference, HashAlgorithmName.SHA256, new() { XPathExclusions = Exclusions }, Ct );
        var signature = Encoding.UTF8.GetString( output.ToArray() );

        foreach ( var (changed, isValid) in new[] { (xml, true), (xml.Replace( "text", "other" ), true), (xml.Replace( "100", "200" ), false) } )
        {
            Assert.Equal( isValid, ( await StreamingXmlDigSig.VerifyDetachedAsync( Stream( changed ), Stream( signature ), b.Certificate, Exclusions, Ct ) ).IsValid );
            Assert.Equal( isValid, XmlDigSig.VerifyDetached( Load( changed ), Load( signature ), b.Certificate, Exclusions ).IsValid );
        }

        Assert.False( ( await StreamingXmlDigSig.VerifyDetachedAsync( Stream( xml ), Stream( signature ), b.Certificate, cancellationToken: Ct ) ).IsValid );
    }


    /// <summary />
    [Fact]
    public async Task SignedContentHasOnlyWhatIsSigned()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignAsync( Xml, new() { XPathExclusions = Exclusions } );
        signed = signed.Replace( "<total>", "<note>note</note><total>" );

        // Another signature, which leaves out something else
        signed = await SignAsync( signed, new()
        {
            XPathExclusions = [ XPathExclusion.From( "not( ancestor-or-self::d:Signature )", ("d", XmlNs.DigSig) ), XPathExclusion.From( "not( ancestor-or-self::d:empty )", ("d", "urn:d") ) ],
        } );

        var content = new MemoryStream();
        var result = await StreamingXmlDigSig.VerifyAsync( Stream( signed ), b.Certificate, content, [ .. Exclusions,
            XPathExclusion.From( "not( ancestor-or-self::d:Signature )", ("d", XmlNs.DigSig) ), XPathExclusion.From( "not( ancestor-or-self::d:empty )", ("d", "urn:d") ) ], Ct );

        // The first one signs the second: it is not valid with it there
        Assert.Equal( 2, result.Signatures.Count );
        Assert.Single( result.Signatures, x => x.IsValid );

        var text = Encoding.UTF8.GetString( content.ToArray() );
        Assert.Contains( "<id>1</id>", text );
        Assert.Contains( "<total>100</total>", text );

        foreach ( var unsigned in new[] { "<id>2</id>", "note", "empty", "Signature" } )
            Assert.DoesNotContain( unsigned, text );
    }


    /// <summary>
    /// Before anything is written.
    /// </summary>
    [Fact]
    public async Task UnsupportedTransforms()
    {
        StreamingXmlDigSigOptions[] all =
        [
            new() { XPathExclusions = [ XPathExclusion.From( "not( ancestor-or-self::total[ 1 ] )" ) ] },
            new() { EnvelopedSignaturePlacement = new Placement() { Transforms = [ new XmlDsigC14NTransform() ] } },
            new() { EnvelopedSignaturePlacement = new Placement() { Pre = x => x.DocumentElement!.SetAttribute( "a", "1" ) } },
            new() { EnvelopedSignaturePlacement = new Placement() { Pre = x => x.DocumentElement!.Attributes[ 0 ].Value = "1" } },
            new() { EnvelopedSignaturePlacement = new Placement() { Pre = x => x.DocumentElement!.RemoveChild( x.DocumentElement.LastChild! ) } },
            new() { EnvelopedSignaturePlacement = new Placement() { Pre = x => x.GetElementsByTagName( "total" )[ 0 ]!.InnerText = "1" } },
            new() { EnvelopedSignaturePlacement = new Placement() { Pre = x => x.GetElementsByTagName( "total" )[ 0 ]!.FirstChild!.Value = "1" } },
            new() { EnvelopedSignaturePlacement = new Placement() { Pre = x => x.DocumentElement!.AppendChild( x.GetElementsByTagName( "total" )[ 0 ]! ) } },
            new() { EnvelopedSignaturePlacement = new Placement() { Pre = x => x.AppendChild( x.CreateComment( "c" ) ) } },
            new() { EnvelopedSignaturePlacement = new Placement() { Place = ( x, s ) => { s.SetAttribute( "Id", "1" ); x.DocumentElement!.AppendChild( s ); } } },
        ];

        foreach ( var options in all )
        {
            var output = new MemoryStream();
            var exception = await Assert.ThrowsAsync<NotSupportedException>( () => StreamingXmlDigSig.SignEnvelopedAsync( Stream( Xml ), output, _cp, _f.Get( KeyType.EcdsaP256 ).KeyReference, HashAlgorithmName.SHA256, options, Ct ) );

            Assert.Contains( "not supported when streaming: use XmlDigSig", exception.Message );
            Assert.Equal( 0, output.Length );
        }

        await Assert.ThrowsAsync<InvalidOperationException>( () => SignAsync( Xml, new() { EnvelopedSignaturePlacement = new Placement() { Place = ( _, _ ) => { } } } ) );
    }


    /// <summary>
    /// Adds in all kinds of places, next to what was left out or not, as it does to the
    /// whole document.
    /// </summary>
    [Theory]
    [InlineData( XmlCanonicalization.XmlDsigExcC14NTransform )]
    [InlineData( XmlCanonicalization.XmlDsigC14NTransform )]
    public async Task SamePlaceAsXmlDigSig( XmlCanonicalization canonicalization )
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        for ( var seed = 0; seed < 300; seed++ )
        {
            var random = new Random( seed );
            var sb = new StringBuilder( "<?xml version='1.0'?><!-- c --><r xmlns='urn:d' xmlns:p='urn:p' xmlns:u='urn:u'>" );

            for ( var i = random.Next( 8 ); i > 0; i-- )
            {
                sb.Append( random.Next( 8 ) switch
                {
                    0 => "<p:content>a<b>b</b><![CDATA[c]]><![CDATA[]]><d/><?pi x?></p:content>",
                    1 => "<p:element k='1'>a<b/></p:element>",
                    2 => "<p:element/>",
                    3 => " ",
                    4 => "<!-- c -->",
                    5 => "<![CDATA[x]]>y",
                    _ => "<none>a<p:content/></none>",
                } );
            }

            var xml = sb.Append( "</r><!-- end -->" ).ToString();


            /*
             * Only from what it asks for
             */
            void Add( XmlDocument document, XmlNode node, int where )
            {
                var ns = XmlNs.CreateManager();
                ns.AddNamespace( "p", "urn:p" );

                var known = document.SelectNodes( "/*/p:content | /*/p:element | /*/p:content/*", ns )!;
                var target = known.Count > 0 ? known[ where % known.Count ]! : null;

                switch ( where % 5 )
                {
                    case 0 when target != null: target.ParentNode!.InsertBefore( node, target ); break;
                    case 1 when target != null: target.ParentNode!.InsertAfter( node, target ); break;
                    case 2 when target != null: target.PrependChild( node ); break;
                    case 3 when target != null: target.AppendChild( node ); break;
                    case 4: document.DocumentElement!.PrependChild( node ); break;
                    default: document.DocumentElement!.AppendChild( node ); break;
                }
            }

            var places = Enumerable.Range( 0, 4 ).Select( _ => random.Next( 60 ) ).ToArray();

            Placement Create( bool needsAll ) => new()
            {
                NeedsAll = needsAll,
                Pre = document =>
                {
                    var added = document.CreateElement( "p", "added", "urn:p" );
                    added.InnerXml = "<in xmlns='' xmlns:q='urn:q' q:a='&#13;&amp;'>t&#13;<!-- c --></in><p:x xmlns:p='urn:other'/>";
                    Add( document, added, places[ 0 ] );
                    Add( document, document.CreateElement( "none", "" ), places[ 1 ] );
                    Add( document, document.CreateTextNode( " a<b " ), places[ 2 ] );
                },
                Place = ( document, signature ) => Add( document, signature, places[ 3 ] ),
            };


            /*
             * 
             */
            var expected = await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( xml ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
            {
                EnvelopedSignaturePlacement = Create( true ),
                Canonicalization = canonicalization,
            }, Ct );

            foreach ( var needsAll in new[] { true, false } )
            {
                var signed = await SignAsync( xml, new() { EnvelopedSignaturePlacement = Create( needsAll ), Canonicalization = canonicalization } );

                Assert.True( WithoutSignature( expected.OuterXml ) == WithoutSignature( signed ), $"Seed {seed}, {needsAll}: {signed}" );

                var result = await StreamingXmlDigSig.VerifyAsync( Stream( signed ), b.Certificate, cancellationToken: Ct );
                Assert.True( result.IsValid, $"Seed {seed}, {needsAll}: {signed}" );
            }
        }
    }


    /// <summary>
    /// Derived from a class which does not need to see the document.
    /// </summary>
    [Fact]
    public async Task FirstAndLastChild()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        foreach ( var xml in new[] { Xml, "<r/>", "<r> </r>" } )
        {
            foreach ( var (placement, isFirst) in new (IEnvelopedSignaturePlacement?, bool)[] { (null, true), (new FirstChildPlacement(), true), (new LastChildPlacement(), false), (new DerivedPlacement(), false) } )
            {
                var signed = await SignAsync( xml, new() { EnvelopedSignaturePlacement = placement, Canonicalization = XmlCanonicalization.XmlDsigC14NTransform } );
                var root = Load( signed ).DocumentElement!;

                Assert.Equal( "Signature", ( isFirst ? root.FirstChild : root.LastChild )!.LocalName );
                Assert.True( ( await StreamingXmlDigSig.VerifyAsync( Stream( signed ), b.Certificate, cancellationToken: Ct ) ).IsValid );
            }
        }
    }


    /// <summary />
    private static string WithoutSignature( string xml )
    {
        // XmlDocument writes carriage returns in text as they are, but only normalizes
        // line endings with a reader which does
        var document = new XmlDocument() { PreserveWhitespace = true };

        using ( var normalized = XmlReader.Create( new StringReader( xml ) ) )
            document.Load( normalized );

        var signature = document.SelectSingleNode( "//ds:Signature", XmlNs.CreateManager() )!;

        // With a mark of where it was
        signature.ParentNode!.ReplaceChild( document.CreateProcessingInstruction( "signature", "" ), signature );

        var transform = new XmlDsigC14NWithCommentsTransform();
        transform.LoadInput( document );

        using var reader = new StreamReader( (Stream) transform.GetOutput( typeof( Stream ) ) );
        return reader.ReadToEnd();
    }


    /// <summary />
    private async Task<string> SignAsync( string xml, StreamingXmlDigSigOptions options )
    {
        var output = new MemoryStream();
        await StreamingXmlDigSig.SignEnvelopedAsync( Stream( xml ), output, _cp, _f.Get( KeyType.EcdsaP256 ).KeyReference, HashAlgorithmName.SHA256, options, Ct );

        return Encoding.UTF8.GetString( output.ToArray() );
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


    /// <summary />
    private sealed class DerivedPlacement : LastChildPlacement;


    /// <summary />
    private sealed class Placement : IEnvelopedSignaturePlacement
    {
        public bool NeedsAll { get; init; } = true;
        public List<Transform>? Transforms { get; init; }
        public Action<XmlDocument> Pre { get; init; } = _ => { };
        public Action<XmlDocument, XmlElement> Place { get; init; } = ( document, signature ) => document.DocumentElement!.AppendChild( signature );

        /// <inheritdoc />
        public PlacementNeeds GetNeeds( XmlQualifiedName child )
        {
            if ( this.NeedsAll == true )
                return PlacementNeeds.Content;

            return child.Namespace != "urn:p" ? PlacementNeeds.None
                : child.Name == "content" ? PlacementNeeds.Content
                : PlacementNeeds.Element;
        }

        /// <inheritdoc />
        public List<Transform>? GetTransforms() => this.Transforms;

        /// <inheritdoc />
        public void PreSignature( XmlDocument document ) => this.Pre( document );

        /// <inheritdoc />
        public void PlaceSignature( XmlDocument document, XmlElement signature ) => this.Place( document, signature );
    }
}
