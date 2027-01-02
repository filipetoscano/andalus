using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// What a signature takes from the elements around it, when canonicalization is
/// inclusive: namespaces, and attributes such as <c>xml:lang</c>.
/// </summary>
internal sealed class SignatureContext
{
    private const string XmlNamespace = "http://www.w3.org/XML/1998/namespace";

    /// <summary>
    /// The <c>xml</c> attributes of the elements which are open.
    /// </summary>
    private readonly Stack<(int Depth, string Name, string Value)> _attributes = new();


    /// <summary>
    /// Reads the attributes of an element, which encloses what is read next.
    /// </summary>
    public void StartElement( XmlReader reader, int depth )
    {
        while ( reader.MoveToNextAttribute() == true )
        {
            if ( reader.NamespaceURI == XmlNamespace )
                _attributes.Push( (depth, reader.LocalName, reader.Value) );
        }

        reader.MoveToElement();
    }


    /// <summary />
    public void EndElement( int depth )
    {
        while ( _attributes.TryPeek( out var attribute ) == true && attribute.Depth >= depth )
            _attributes.Pop();
    }


    /// <summary>
    /// Writes the start tag of an element with all of it.
    /// </summary>
    /// <param name="writer">Writer.</param>
    /// <param name="namespaces">Namespaces which are declared, by prefix.</param>
    public void WriteStart( XmlWriter writer, IDictionary<string, string> namespaces )
    {
        writer.WriteStartElement( "", "context", namespaces.TryGetValue( "", out var ns ) == true ? ns : "" );

        foreach ( var (prefix, uri) in namespaces )
        {
            if ( prefix.Length > 0 )
                writer.WriteAttributeString( "xmlns", prefix, null, uri );
        }

        // From the innermost element, which the others do not replace
        var written = new HashSet<string>();

        foreach ( var (_, name, value) in _attributes )
        {
            if ( written.Add( name ) == true )
                writer.WriteAttributeString( "xml", name, XmlNamespace, value );
        }
    }
}
