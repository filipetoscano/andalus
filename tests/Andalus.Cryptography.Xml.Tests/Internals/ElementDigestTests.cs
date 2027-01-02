using Andalus.Cryptography.Xml.Internals;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests.Internals;

/// <summary />
public class ElementDigestTests
{
    private const string Xml = """
        <r xmlns="urn:d" xmlns:a="urn:1" xmlns:u="urn:u" xml:lang="pt" xml:space="preserve" xml:id="i"><x xmlns="" xmlns:a="urn:2" xml:lang="en"><e a:b="1"><!-- c --></e></x></r>
        """;


    /// <summary>
    /// The closest namespaces and <c>xml</c> attributes count, as the standards say.
    /// Java, for one, takes the outermost attributes instead.
    /// </summary>
    [Theory]
    [InlineData( "http://www.w3.org/TR/2001/REC-xml-c14n-20010315", "<e xmlns:a=\"urn:2\" xmlns:u=\"urn:u\" xml:id=\"i\" xml:lang=\"en\" xml:space=\"preserve\" a:b=\"1\"></e>" )]
    [InlineData( "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments", "<e xmlns:a=\"urn:2\" xmlns:u=\"urn:u\" xml:id=\"i\" xml:lang=\"en\" xml:space=\"preserve\" a:b=\"1\"><!-- c --></e>" )]
    [InlineData( "http://www.w3.org/2006/12/xml-c14n11", "<e xmlns:a=\"urn:2\" xmlns:u=\"urn:u\" xml:lang=\"en\" xml:space=\"preserve\" a:b=\"1\"></e>" )]
    [InlineData( "http://www.w3.org/2001/10/xml-exc-c14n#", "<e xmlns:a=\"urn:2\" a:b=\"1\"></e>" )]
    public void TakesTheClosest( string canonicalization, string expected )
    {
        var document = new XmlDocument() { PreserveWhitespace = true };
        document.LoadXml( Xml );

        var element = (XmlElement) document.SelectSingleNode( "//e" )!;

        Assert.Equal(
            SHA256.HashData( Encoding.UTF8.GetBytes( expected ) ),
            ElementDigest.Compute( element, canonicalization, HashAlgorithmName.SHA256 ) );
    }


    /// <summary />
    [Fact]
    public void UnknownCanonicalization()
    {
        var document = new XmlDocument();
        document.LoadXml( "<r/>" );

        Assert.Throws<CryptographicException>( () => ElementDigest.Compute( document.DocumentElement!, "urn:other", HashAlgorithmName.SHA256 ) );
    }
}
