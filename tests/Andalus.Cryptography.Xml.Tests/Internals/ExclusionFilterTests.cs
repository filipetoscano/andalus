using Andalus.Cryptography.Xml.Internals;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests.Internals;

/// <summary />
public class ExclusionFilterTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly string[] Expressions =
    [
        "not( ancestor-or-self::a )",
        "not( ancestor-or-self::p:b )",
        "not( ancestor-or-self::a[ id != 'x' ] )",
        "not( ancestor-or-self::a[ id = 'x' ] )",
        "not( ancestor-or-self::p:b[ .//id != 'x' ] )",
        "not( ancestor-or-self::p:b[ .//id = 'xy' ] )",
        "not( ancestor-or-self::a[ .//p:b != 'x' ] )",
        "not( ancestor-or-self::a[ a = '' ] )",
        "not( ancestor-or-self::a[ .//a != 'x' ] )",
        "not( ancestor-or-self::id[ p:b = 'x' ] )",
    ];


    /// <summary>
    /// Nested elements, several ids, text in several nodes, and up to three transforms,
    /// with and without a signature, as the transforms do it over an <see cref="XmlDocument" />.
    /// </summary>
    [Theory]
    [InlineData( 0 )]
    [InlineData( 1 )]
    [InlineData( 2 )]
    [InlineData( 3 )]
    public async Task SameAsTransforms( int part )
    {
        var excluded = 0;

        for ( var i = 0; i < 750; i++ )
        {
            var seed = part * 750 + i;
            var random = new Random( seed );
            var hasSignature = random.Next( 2 ) == 0;
            var isInclusive = random.Next( 2 ) == 0;

            var sb = new StringBuilder( "<r xmlns:p='urn:p'>" );

            for ( var n = random.Next( 1, 4 ); n > 0; n-- )
                Append( sb, random, 1 );

            if ( hasSignature == true )
            {
                sb.Append( "<a><s:Signature xmlns:s='http://www.w3.org/2000/09/xmldsig#'>" );
                Append( sb, random, 2 );
                sb.Append( "<id>x</id></s:Signature>" );
                Append( sb, random, 2 );
                sb.Append( "</a>" );
            }

            var xml = sb.Append( "</r>" ).ToString();
            var xpaths = Enumerable.Range( 0, random.Next( 1, 4 ) )
                .Select( _ => XPathExclusion.From( Expressions[ random.Next( Expressions.Length ) ], ("p", "urn:p") ).ToTransform() )
                .ToArray();

            var expected = Transform( xml, xpaths, hasSignature, isInclusive, out var without );

            using var digests = new DigestConsumer();
            var digest = new DocumentDigest( HashAlgorithmName.SHA256, isInclusive, hasSignature ? 0 : null, [ .. xpaths.Select( x => ExclusionRule.Parse( x )! ) ] );
            digests.Add( digest );

            // Another one, which must not be affected
            var all = new DocumentDigest( HashAlgorithmName.SHA256, isInclusive, hasSignature ? 0 : null );
            digests.Add( all );

            await digests.ReadAsync( new MemoryStream( Encoding.UTF8.GetBytes( xml ) ), Ct );

            Assert.True( SHA256.HashData( expected ).SequenceEqual( digests.Get( digest ) ), $"Seed {seed}: {xml}" );
            Assert.Equal( SHA256.HashData( without ), digests.Get( all ) );


            // Content which is given to the caller
            var content = new MemoryStream();
            using var single = new DigestConsumer( content );
            single.Add( digest );
            await single.ReadAsync( new MemoryStream( Encoding.UTF8.GetBytes( xml ) ), Ct );

            Assert.True( expected.AsSpan().SequenceEqual( content.ToArray() ), $"Content, seed {seed}: {xml}" );

            if ( expected.Length != without.Length )
                excluded++;
        }

        Assert.InRange( excluded, 200, 749 );
    }


    /// <summary />
    [Theory]
    [InlineData( "not( ancestor-or-self::a[ 1 ] )" )]
    [InlineData( "not( ancestor-or-self::* )" )]
    [InlineData( "not( ancestor-or-self::p:* )" )]
    [InlineData( "not( ancestor-or-self::a[ @id != 'x' ] )" )]
    [InlineData( "not( ancestor-or-self::a[ b != 1 ] )" )]
    [InlineData( "not( ancestor-or-self::a[ b != 'x' or c ] )" )]
    [InlineData( "not( ancestor-or-self::a ) and true()" )]
    [InlineData( "ancestor-or-self::a" )]
    [InlineData( "not( ancestor::a )" )]
    public void OthersAreNotParsed( string xpath )
    {
        Assert.Null( ExclusionRule.Parse( XPathExclusion.From( xpath, ("p", "urn:p") ).ToTransform() ) );
    }


    /// <summary>
    /// Longer than what is read, and written, at a time.
    /// </summary>
    [Theory]
    [InlineData( "x", true )]
    [InlineData( "other", false )]
    public async Task LongElements( string id, bool isIncluded )
    {
        var text = new string( 't', 300_000 );
        var xml = $"<r>{text}<a>{text}<id>{id}</id>{text}</a>{text}</r>";
        var expected = isIncluded ? xml : $"<r>{text}{text}</r>";

        var content = new MemoryStream();
        using var digests = new DigestConsumer( content );
        var digest = Digest( "not( ancestor-or-self::a[ id != 'x' ] )" );
        digests.Add( digest );
        await digests.ReadAsync( new MemoryStream( Encoding.UTF8.GetBytes( xml ) ), Ct );

        Assert.Equal( SHA256.HashData( Encoding.UTF8.GetBytes( expected ) ), digests.Get( digest ) );
        Assert.Equal( expected.Length, content.Length );
    }


    /// <summary />
    [Fact]
    public async Task OpenElementsAreLimited()
    {
        var deep = string.Concat( Enumerable.Repeat( "<a>", ExclusionFilter.MaxOpen + 1 ) ) + string.Concat( Enumerable.Repeat( "</a>", ExclusionFilter.MaxOpen + 1 ) );

        using var digests = new DigestConsumer();
        digests.Add( Digest( "not( ancestor-or-self::a[ id != 'x' ] )" ) );

        await Assert.ThrowsAsync<CryptographicException>( () => digests.ReadAsync( new MemoryStream( Encoding.UTF8.GetBytes( deep ) ), Ct ) );


        /*
         * Only what waits to be written is limited
         */
        var large = new byte[ DigestConsumer.MaxPending + 200_000 ];
        large.AsSpan().Fill( (byte) 't' );
        Encoding.UTF8.GetBytes( "<r><a>" ).CopyTo( large, 0 );
        Encoding.UTF8.GetBytes( "</a></r>" ).CopyTo( large, large.Length - 8 );

        foreach ( var (xpath, hasContent, isLimited) in new[]
        {
            ("not( ancestor-or-self::a[ id != 'x' ] )", true, true),
            ("not( ancestor-or-self::a[ id != 'x' ] )", false, false),
            ("not( ancestor-or-self::a )", true, false),
        } )
        {
            using var other = new DigestConsumer( hasContent ? Stream.Null : null );
            other.Add( Digest( xpath ) );
            var exception = await Record.ExceptionAsync( () => other.ReadAsync( new MemoryStream( large ), Ct ) );

            Assert.Equal( isLimited, exception is CryptographicException );
            Assert.True( isLimited || exception == null );
        }
    }


    /// <summary />
    private static DocumentDigest Digest( string xpath )
    {
        return new DocumentDigest( HashAlgorithmName.SHA256, false, null, [ ExclusionRule.Parse( XPathExclusion.From( xpath ).ToTransform() )! ] );
    }


    /// <summary />
    private static void Append( StringBuilder sb, Random random, int depth )
    {
        var name = random.Next( 6 ) switch { 0 or 1 => "a", 2 or 3 => "p:b", 4 => "id", _ => "c" };
        sb.Append( '<' ).Append( name ).Append( '>' );

        for ( var n = random.Next( depth > 6 ? 2 : 4 ); n > 0; n-- )
        {
            switch ( random.Next( 9 ) )
            {
                case 0: sb.Append( 'x' ); break;
                case 1: sb.Append( "<!-- c -->" ); break;
                case 2: sb.Append( "<![CDATA[x]]>" ); break;
                case 3: sb.Append( "<id>x</id>" ); break;
                case 4: sb.Append( "<id>x<!-- -->y</id>" ); break;
                case 5: sb.Append( ' ' ); break;
                default:
                    if ( depth < 8 )
                        Append( sb, random, depth + 1 );
                    break;
            }
        }

        sb.Append( "</" ).Append( name ).Append( '>' );
    }


    /// <summary />
    private static byte[] Transform( string xml, XmlDsigXPathTransform[] xpaths, bool hasSignature, bool isInclusive, out byte[] without )
    {
        var document = new XmlDocument() { PreserveWhitespace = true };
        document.LoadXml( xml );

        // As SignedXml does for a reference to the document
        foreach ( var comment in document.SelectNodes( "//comment()" )!.Cast<XmlNode>().ToArray() )
            comment.ParentNode!.RemoveChild( comment );

        if ( hasSignature == true )
        {
            var signature = document.SelectSingleNode( "//ds:Signature", XmlNs.CreateManager() )!;
            signature.ParentNode!.RemoveChild( signature );
        }

        without = Canonicalize( document, isInclusive );

        object output = document;

        foreach ( var xpath in xpaths )
        {
            var transform = PruningXPathTransform.Replace( xpath );
            transform.LoadInput( output );
            output = transform.GetOutput();
        }

        return Canonicalize( Assert.IsType<XmlDocument>( output ), isInclusive );
    }


    /// <summary />
    private static byte[] Canonicalize( XmlDocument document, bool isInclusive )
    {
        Transform transform = isInclusive == true ? new XmlDsigC14NTransform() : new XmlDsigExcC14NTransform();
        transform.LoadInput( document );

        var content = new MemoryStream();
        ( (Stream) transform.GetOutput( typeof( Stream ) ) ).CopyTo( content );

        return content.ToArray();
    }
}
