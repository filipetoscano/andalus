namespace Andalus.Cryptography.Xml.Tests;

/// <summary />
public class XPathExclusionTests
{
    /// <summary />
    [Fact]
    public void FromIsTheSameAsTheInitializer()
    {
        var expected = new XPathExclusion()
        {
            XPath = "not( ancestor-or-self::a:x[ b:y ] )",
            Namespaces = new Dictionary<string, string>() { { "a", "urn:a" }, { "b", "urn:b" } },
        };

        var actual = XPathExclusion.From( "not( ancestor-or-self::a:x[ b:y ] )", ("a", "urn:a"), ("b", "urn:b") );

        Assert.Equal( expected.XPath, actual.XPath );
        Assert.Equal( expected.Namespaces, actual.Namespaces );
        Assert.Equal( expected.ToTransform().GetXml().OuterXml, actual.ToTransform().GetXml().OuterXml );
    }


    /// <summary>
    /// Neither the dictionary it was created from, nor the one it returns, can
    /// change what is allowed.
    /// </summary>
    [Fact]
    public void NamespacesCannotBeChanged()
    {
        var namespaces = new Dictionary<string, string>() { { "a", "urn:a" } };
        var exclusion = new XPathExclusion() { XPath = "self::a:x", Namespaces = namespaces };

        namespaces[ "a" ] = "urn:other";
        namespaces.Add( "b", "urn:b" );

        Assert.Equal( "urn:a", Assert.Single( exclusion.Namespaces! ).Value );

        foreach ( var x in new[] { exclusion, XPathExclusion.From( "self::a:x", ("a", "urn:a") ) } )
        {
            var returned = Assert.IsAssignableFrom<IDictionary<string, string>>( x.Namespaces );
            Assert.Throws<NotSupportedException>( () => returned[ "a" ] = "urn:other" );
            Assert.Throws<NotSupportedException>( () => returned.Clear() );
        }
    }


    /// <summary />
    [Fact]
    public void FromWithoutNamespaces()
    {
        var exclusion = XPathExclusion.From( "not( ancestor-or-self::x )" );

        Assert.Empty( exclusion.Namespaces! );
        Assert.Contains( "not( ancestor-or-self::x )", exclusion.ToTransform().GetXml().OuterXml );
    }


    /// <summary />
    [Fact]
    public void FromRejectsInvalidArguments()
    {
        Assert.Throws<ArgumentNullException>( () => XPathExclusion.From( null! ) );
        Assert.Throws<ArgumentException>( () => XPathExclusion.From( " " ) );
        Assert.Throws<ArgumentException>( () => XPathExclusion.From( "self::a:x", ("a", "urn:a"), ("a", "urn:b") ) );
    }
}
