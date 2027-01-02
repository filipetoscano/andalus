using Andalus.Cryptography.Xml.Algorithms;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Digest of an element of a document, such as <c>ds:SignedInfo</c>.
/// </summary>
/// <remarks>
/// <see cref="SignedXml" /> does not follow the standard in what an element takes from
/// those around it: it always looks at the document element of what is signed, rather
/// than at where the signature is, and adds attributes such as <c>xml:lang</c> even when
/// canonicalization is exclusive. Other software rejects such signatures.
/// </remarks>
internal static class ElementDigest
{
    private const string XmlNamespace = "http://www.w3.org/XML/1998/namespace";


    /// <summary />
    /// <param name="element">Element, where it is in its document.</param>
    /// <param name="canonicalization">Algorithm URI.</param>
    /// <param name="hashAlgorithm">Hash algorithm.</param>
    /// <exception cref="CryptographicException">The canonicalization is not known.</exception>
    public static byte[] Compute( XmlElement element, string canonicalization, HashAlgorithmName hashAlgorithm )
    {
        Transform transform = canonicalization switch
        {
            SignedXml.XmlDsigC14NTransformUrl or XmlDsigC14N11Transform.AlgorithmUri => new XmlDsigC14NTransform(),
            SignedXml.XmlDsigC14NWithCommentsTransformUrl or XmlDsigC14N11WithCommentsTransform.AlgorithmUri => new XmlDsigC14NWithCommentsTransform(),
            SignedXml.XmlDsigExcC14NTransformUrl => new XmlDsigExcC14NTransform(),
            SignedXml.XmlDsigExcC14NWithCommentsTransformUrl => new XmlDsigExcC14NWithCommentsTransform(),
            _ => throw new CryptographicException( $"The canonicalization method '{canonicalization}' is not allowed." ),
        };

        var document = new XmlDocument() { PreserveWhitespace = true };
        var copy = (XmlElement) document.AppendChild( document.ImportNode( element, true ) )!;

        // When exclusive, those which are not in use are left out
        foreach ( var (prefix, ns) in GetNamespacesInScope( element ) )
        {
            if ( ns.Length > 0 )
                copy.SetAttribute( prefix.Length == 0 ? "xmlns" : "xmlns:" + prefix, ns );
        }

        if ( transform is XmlDsigC14NTransform )
            AddXmlAttributes( copy, element, isVersion11: canonicalization is XmlDsigC14N11Transform.AlgorithmUri or XmlDsigC14N11WithCommentsTransform.AlgorithmUri );

        transform.LoadInput( document );
        using var output = (Stream) transform.GetOutput( typeof( Stream ) );

        return CryptographicOperations.HashData( hashAlgorithm, output );
    }


    /// <summary>
    /// Namespaces by prefix, of which the closest counts: also those which elements
    /// created in memory are in without declaring them, as they will be when written.
    /// </summary>
    internal static Dictionary<string, string> GetNamespacesInScope( XmlElement element )
    {
        var namespaces = new Dictionary<string, string>();

        for ( var node = element; node != null; node = node.ParentNode as XmlElement )
        {
            namespaces.TryAdd( node.Prefix, node.NamespaceURI );

            foreach ( XmlAttribute attribute in node.Attributes )
            {
                if ( attribute.Name == "xmlns" )
                    namespaces.TryAdd( "", attribute.Value );
                else if ( attribute.Prefix == "xmlns" )
                    namespaces.TryAdd( attribute.LocalName, attribute.Value );
                else if ( attribute.Prefix.Length > 0 && attribute.Prefix != "xml" )
                    namespaces.TryAdd( attribute.Prefix, attribute.NamespaceURI );
            }
        }

        return namespaces;
    }


    /// <summary>
    /// Adds the <c>xml</c> attributes of the elements around it, of which the closest
    /// counts.
    /// </summary>
    private static void AddXmlAttributes( XmlElement copy, XmlElement element, bool isVersion11 )
    {
        for ( var ancestor = element.ParentNode as XmlElement; ancestor != null; ancestor = ancestor.ParentNode as XmlElement )
        {
            foreach ( XmlAttribute attribute in ancestor.Attributes )
            {
                if ( attribute.NamespaceURI != XmlNamespace || copy.HasAttribute( attribute.LocalName, XmlNamespace ) == true )
                    continue;

                // An id is of a single element: version 1.0 did not know of it
                if ( isVersion11 == true && attribute.LocalName == "id" )
                    continue;

                copy.SetAttribute( "xml:" + attribute.LocalName, attribute.Value );
            }
        }
    }
}
