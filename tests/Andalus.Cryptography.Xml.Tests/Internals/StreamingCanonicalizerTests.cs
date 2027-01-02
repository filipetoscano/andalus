using Andalus.Cryptography.Xml.Internals;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests.Internals;

/// <summary>
/// Streaming canonical form, against the one which .NET computes.
/// </summary>
public class StreamingCanonicalizerTests
{
    /// <summary />
    [Theory]
    [InlineData( "<r/>" )]
    [InlineData( "<r a='x&#10;y&#9;z&#13;' b='&quot;&lt;&amp;&gt;&apos;'/>" )]
    [InlineData( "<r>1 &gt; 0 &amp;&amp; 2 &lt; 3 \" ' &#13; &#9;</r>" )]
    [InlineData( "<r>a\r\nb\rc\nd</r>" )]
    [InlineData( "<r a='a\r\nb\tc'/>" )]
    [InlineData( "<r><![CDATA[a<b&c>]]>tail<![CDATA[]]></r>" )]
    [InlineData( "<r>a<!-- comment -->b</r>" )]
    [InlineData( "<r>\u00e9\u20ac\U0001F600</r>" )]
    [InlineData( "<r \u00e9='\U0001F600'/>" )]
    [InlineData( "<r><w xml:lang='pt' xml:space='preserve'> </w></r>" )]
    [InlineData( "<r xmlns:unused='urn:u'><a/></r>" )]
    [InlineData( "<r xmlns='urn:d'><e xmlns=''><f/></e><g/></r>" )]
    [InlineData( "<r xmlns='urn:d'><w xmlns='urn:d'/></r>" )]
    [InlineData( "<r xmlns=''/>" )]
    [InlineData( "<r xmlns='urn:d' xmlns:a='urn:a' b='2' a:z='1' a='3'/>" )]
    [InlineData( "<r xmlns:b='urn:1' xmlns:a='urn:2' a:x='1' b:x='2' b:a='3' x='4'/>" )]
    [InlineData( "<r xmlns:a='urn:a' a:z='1'><a:e xmlns:a='urn:b' a:q='1'/><a:e/></r>" )]
    [InlineData( "<r xmlns:a='urn:a' xmlns:b='urn:a'><a:e b:q='1'><b:f a:q='1'/></a:e></r>" )]
    [InlineData( "<r xmlns='urn:d'><x:y xmlns:x='urn:x'><x:z><w/></x:z></x:y><x:y xmlns:x='urn:x'/></r>" )]
    [InlineData( "<a:r xmlns:a='urn:&quot;&amp;&lt;'/>" )]
    [InlineData( "<?xml version='1.0'?>\n<?before data ?>\n<!-- c -->\n<r><?in  a<b ?><?none?></r>\n<?after?>\n<!-- c -->\n<?last x?>\n" )]
    public async Task SameAsDotNet( string xml )
    {
        Assert.Equal( DotNet( xml, false ), await StreamingAsync( xml, false ) );
        Assert.Equal( DotNet( xml, true ), await StreamingAsync( xml, true ) );
    }


    /// <summary>
    /// Characters which are escaped or take several bytes, at each position around
    /// the end of a part.
    /// </summary>
    [Theory]
    [InlineData( "\U0001F600" )]
    [InlineData( "\r\n" )]
    [InlineData( "&#13;" )]
    [InlineData( "&amp;" )]
    [InlineData( "\u20ac" )]
    public async Task LongText( string special )
    {
        for ( var i = -4; i <= 2; i++ )
        {
            var padding = new string( 'x', XmlStreamConsumer.ChunkSize + i );
            var xml = $"<r><a>{padding}{special}{padding}{special}{special}</a>{( special[ 0 ] == '&' ? "" : $"<![CDATA[{padding}{special}{padding}]]>" )}</r>";

            Assert.Equal( DotNet( xml, false ), await StreamingAsync( xml, false ) );
        }
    }


    /// <summary />
    [Fact]
    public async Task RandomDocuments()
    {
        for ( var seed = 0; seed < 3000; seed++ )
        {
            var sb = new StringBuilder();
            Append( sb, new Random( seed ), new() { [ "" ] = "" }, 0 );
            var xml = sb.ToString();

            Assert.True( DotNet( xml, false ) == await StreamingAsync( xml, false ), $"Exclusive, seed {seed}: {xml}" );
            Assert.True( DotNet( xml, true ) == await StreamingAsync( xml, true ), $"Inclusive, seed {seed}: {xml}" );
        }
    }


    /// <summary />
    private static void Append( StringBuilder sb, Random random, Dictionary<string, string> scope, int depth )
    {
        string[] prefixes = [ "", "a", "b", "c" ];
        scope = new( scope );
        var declarations = new StringBuilder();

        foreach ( var prefix in prefixes.Where( _ => random.Next( 3 ) == 0 ) )
        {
            var ns = prefix == "" && random.Next( 2 ) == 0 ? "" : "urn:" + random.Next( 3 );
            scope[ prefix ] = ns;
            declarations.Append( prefix == "" ? $" xmlns='{ns}'" : $" xmlns:{prefix}='{ns}'" );
        }

        var known = scope.Keys.ToArray();
        var element = known[ random.Next( known.Length ) ];
        var name = ( element == "" ? "" : element + ":" ) + "e" + random.Next( 3 );
        var used = new HashSet<string>();
        sb.Append( '<' ).Append( name );

        for ( var i = random.Next( 4 ); i > 0; i-- )
        {
            var prefix = known[ random.Next( known.Length ) ];
            var local = "t" + random.Next( 3 );

            if ( used.Add( ( prefix == "" ? "" : scope[ prefix ] ) + "|" + local ) == true )
                sb.Append( ' ' ).Append( prefix == "" ? "" : prefix + ":" ).Append( local ).Append( "='v&#10;&amp;'" );

            if ( i == 1 )
                sb.Append( declarations );
        }

        // Declarations can come after the attributes which use them, or be left out
        // when the names in use do not need them
        if ( sb.ToString().EndsWith( declarations.ToString(), StringComparison.Ordinal ) == false || declarations.Length == 0 )
            sb.Append( declarations );

        sb.Append( '>' );

        for ( var i = random.Next( depth > 4 ? 1 : 4 ); i > 0; i-- )
        {
            Append( sb, random, scope, depth + 1 );
            sb.Append( random.Next( 4 ) switch { 0 => "text &lt;", 1 => "\r\n ", 2 => "<?p d?>", _ => "<!--c-->" } );
        }

        sb.Append( "</" ).Append( name ).Append( '>' );
    }


    /// <summary />
    private static string DotNet( string xml, bool isInclusive )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };

        // As XML requires, line endings are normalized: XmlDocument only does it with a reader of these
        using ( var reader = XmlReader.Create( new StringReader( xml ) ) )
            doc.Load( reader );

        Transform transform = isInclusive == true ? new XmlDsigC14NTransform() : new XmlDsigExcC14NTransform();
        transform.LoadInput( doc );

        using var output = new StreamReader( (Stream) transform.GetOutput( typeof( Stream ) ) );
        return output.ReadToEnd();
    }


    /// <summary />
    private static async Task<string> StreamingAsync( string xml, bool isInclusive )
    {
        var output = new MemoryStream();
        using var digests = new DigestConsumer( output );
        var digest = new DocumentDigest( HashAlgorithmName.SHA256, isInclusive );
        digests.Add( digest );

        await digests.ReadAsync( new MemoryStream( Encoding.UTF8.GetBytes( xml ) ), TestContext.Current.CancellationToken );

        Assert.Equal( SHA256.HashData( output.ToArray() ), digests.Get( digest ) );
        return Encoding.UTF8.GetString( output.ToArray() );
    }
}
