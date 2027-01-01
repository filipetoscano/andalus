using Andalus.Cryptography.Xml.Internals;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests.Internals;

/// <summary>
/// The transform must sign exactly what .NET's own does, for other software to
/// verify it: except for text in several nodes, part of which .NET leaves out.
/// </summary>
public class PruningXPathTransformTests
{
    private const string NotSignature = "not( ancestor-or-self::ds:Signature )";
    private const string NotB = "not( ancestor-or-self::b )";

    private static readonly string[] Documents =
    [
        "<r><a>1</a><b>2</b><c>3</c></r>",
        "<r>\n  <a x='1' />\n  <b y='2'><a /></b>\n  <c z='3' w='&lt;&#13;'>t &amp; u</c>\n</r>",
        "<r>x<b />y<b>z</b><b />w</r>",
        "<r> <b /> <b /> <c /> </r>",
        "<r>one<c><![CDATA[ <two> ]]></c><!-- c --><c><!-- c -->three</c></r>",
        "<?xml version='1.0'?>\n<?pi one?>\n<!-- c -->\n<r><?pi two?><b><?pi three?></b></r>\n<!-- c -->\n<?pi four?>",
        "<r xmlns='urn:d' xmlns:p='urn:p' xml:lang='pt'><p:a p:x='1' xml:space='preserve'> <q xmlns='urn:q' xmlns:p='urn:p2' p:y='2' /></p:a></r>",
        "<r xmlns:p='urn:p'><b xmlns:n='urn:n'><n:a /></b><p:c xmlns:n='urn:n' xmlns:p='urn:p' n:x='1' /></r>",
        "<r xmlns='urn:d'><a xmlns=''><b /></a></r>",
        "<r><ds:Signature xmlns:ds='http://www.w3.org/2000/09/xmldsig#'><ds:Object><b /></ds:Object></ds:Signature><b /><c /></r>",
        "<b><a /></b>",
    ];

    private static readonly string[][] Expressions =
    [
        // Whole subtrees
        [ NotSignature ],
        [ NotB ],
        [ NotSignature, NotB ],
        [ NotB, "not( ancestor-or-self::c )" ],
        [ "not( ancestor-or-self::*[ @x = '1' ] )" ],
        [ "true()" ],
        [ "not( self::comment() )" ],

        // Depend on how the previous transform leaves the text
        [ NotB, "not( self::text()[ contains( ., 'y' ) ] )" ],
        [ NotB, "not( self::text()[ . = 'x' ] )" ],

        // Anything else
        [ "false()" ],
        [ "not( self::b )" ],
        [ "not( self::c )", NotB ],
        [ "self::text()" ],
        [ "not( self::r )" ],
        [ "count( . | ../@* ) != count( ../@* )" ],
        [ "ancestor-or-self::c" ],
    ];


    /// <summary />
    public static TheoryData<XmlCanonicalization> Canonicalizations => new( Enum.GetValues<XmlCanonicalization>() );


    /// <summary>
    /// Every document with every expression.
    /// </summary>
    [Theory]
    [MemberData( nameof( Canonicalizations ) )]
    public void SignsTheSameAsDotNet( XmlCanonicalization canonicalization )
    {
        foreach ( var xml in Documents )
        {
            foreach ( var expressions in Expressions )
            {
                foreach ( var uri in new[] { "", "#xpointer(/)" } )
                {
                    var expected = Digest( xml, uri, expressions, canonicalization, x => x );
                    var actual = Digest( xml, uri, expressions, canonicalization, x => new PruningXPathTransform( x ) );

                    Assert.True( expected == actual, $"{string.Join( " then ", expressions )}, URI '{uri}', on: {xml}\nexpected {expected}\nactual   {actual}" );
                }
            }
        }
    }


    /// <summary>
    /// Text in several nodes is signed as the same text in one: no part of it is
    /// left out.
    /// </summary>
    [Theory]
    [InlineData( "", "<r>one<!-- c -->two<c>\n  <!-- c -->\n</c></r>", "<r>onetwo<c>\n  \n</c></r>" )]
    [InlineData( "", "<r>one<b /><!-- c -->two<![CDATA[x]]><b />three</r>", "<r>one<b />twox<b />three</r>" )]
    [InlineData( "", "<r>one<![CDATA[ <two> ]]>three<c><![CDATA[four]]></c></r>", "<r>one &lt;two&gt; three<c>four</c></r>" )]
    [InlineData( "#xpointer(/)", "<r>one<![CDATA[ <two> ]]>three<c><![CDATA[four]]></c></r>", "<r>one &lt;two&gt; three<c>four</c></r>" )]
    [InlineData( "#xpointer(/)", "<r>one<!-- c --><![CDATA[two]]>three</r>", "<r>one<!-- c -->twothree</r>" )]
    public void SignsTextInSeveralNodes( string uri, string xml, string joined )
    {
        foreach ( var canonicalization in Enum.GetValues<XmlCanonicalization>() )
        {
            foreach ( var expressions in Expressions )
            {
                var expected = Digest( joined, uri, expressions, canonicalization, x => x );
                var actual = Digest( xml, uri, expressions, canonicalization, x => new PruningXPathTransform( x ) );

                Assert.True( expected == actual, $"{string.Join( " then ", expressions )}, {canonicalization}\nexpected {expected}\nactual   {actual}" );
            }
        }
    }


    /// <summary>
    /// The comparison is of signed content, not only of exceptions.
    /// </summary>
    [Fact]
    public void ComparesSignedContent()
    {
        Assert.Equal( "<r><a>1</a><c>3</c></r>", Digest( Documents[ 0 ], "", [ NotB ], XmlCanonicalization.XmlDsigExcC14NTransform, x => x ) );
    }


    /// <summary>
    /// Whole subtrees are removed from the document; otherwise, the node list of
    /// the base class is returned.
    /// </summary>
    [Theory]
    [InlineData( NotB, "<r>xy<c /></r>" )]
    [InlineData( "true()", "<r>x<b>1</b>y<c /></r>" )]
    [InlineData( "not( self::b )", null )]
    [InlineData( "false()", null )]
    public void ReturnsDocumentForWholeSubtrees( string xpath, string? expected )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( "<r>x<b>1</b>y<c /></r>" );

        var transform = new PruningXPathTransform( XPath( xpath ) );
        transform.LoadInput( doc );
        var output = transform.GetOutput();

        if ( expected != null )
            Assert.Equal( expected, Assert.IsType<XmlDocument>( output ).OuterXml );
        else
            Assert.IsAssignableFrom<XmlNodeList>( output );
    }


    /// <summary />
    [Fact]
    public void WritesTheSameXml()
    {
        var original = XPath( "not( ancestor-or-self::ds:Signature[ 1 < 2 ] )" );

        Assert.Equal( original.GetXml().OuterXml, new PruningXPathTransform( original ).GetXml().OuterXml );
    }


    /// <summary>
    /// The digest which SignedXml computes, or the type of exception it throws.
    /// </summary>
    private static string Digest( string xml, string uri, string[] expressions, XmlCanonicalization canonicalization, Func<XmlDsigXPathTransform, Transform> create )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( xml );

        var reference = new Reference( uri );
        reference.AddTransform( new XmlDsigEnvelopedSignatureTransform() );

        foreach ( var xpath in expressions )
            reference.AddTransform( create( XPath( xpath ) ) );

        reference.AddTransform( canonicalization switch
        {
            XmlCanonicalization.XmlDsigC14NTransform or XmlCanonicalization.XmlDsigC14N11Transform => new XmlDsigC14NTransform(),
            XmlCanonicalization.XmlDsigC14NWithCommentsTransform or XmlCanonicalization.XmlDsigC14N11WithCommentsTransform => new XmlDsigC14NWithCommentsTransform(),
            XmlCanonicalization.XmlDsigExcC14NTransform => new XmlDsigExcC14NTransform(),
            _ => new XmlDsigExcC14NWithCommentsTransform(),
        } );

        var capture = new CaptureTransform();
        reference.AddTransform( capture );

        using var key = new HMACSHA256( [ 1 ] );
        var signedXml = new SignedXml( doc );
        signedXml.AddReference( reference );

        try
        {
            signedXml.ComputeSignature( key );
        }
        catch ( Exception ex )
        {
            return ex.GetType().Name;
        }

        using var content = (MemoryStream) capture.GetOutput();
        return Encoding.UTF8.GetString( content.ToArray() );
    }


    /// <summary />
    private static XmlDsigXPathTransform XPath( string xpath )
    {
        return new XPathExclusion()
        {
            XPath = xpath,
            Namespaces = new() { { "ds", XmlNs.DigSig } },
        }.ToTransform();
    }
}
