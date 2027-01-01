using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using System.Xml.XPath;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// The XPath transform, without two problems of <see cref="XmlDsigXPathTransform" />:
/// it leaves part of the text out of the signed content, and takes time
/// proportional to the square of the document's size.
/// </summary>
/// <remarks>
/// <para>
/// Where text is in several nodes, such as <c>100&lt;!-- --&gt;000</c> once the
/// comment is discarded, or <c>100&lt;![CDATA[000]]&gt;</c>, the base class includes
/// only the first one. Anyone could then add text to a signed document, and leave
/// its signature valid. Here, text is joined first. For a document without such
/// text, the signed content is the same as the base class's.
/// </para>
/// <para>
/// The base class returns a list of nodes, which canonicalization then searches
/// once for each node in the document. This returns the document instead, without
/// the nodes which the expression excludes.
/// </para>
/// <para>
/// The two are the same only when whole subtrees are excluded, which is what
/// <c>not( ancestor-or-self::x )</c> does. For anything else, such as an excluded
/// element with an included child, this leaves the work to the base class.
/// </para>
/// </remarks>
internal sealed class PruningXPathTransform : XmlDsigXPathTransform
{
    private const string XmlnsNamespace = "http://www.w3.org/2000/xmlns/";

    private readonly string _xpath;
    private readonly XmlNamespaceManager _namespaces;
    private XmlDocument? _input;


    /// <summary />
    /// <param name="transform">Transform to take the expression and namespaces from.</param>
    public PruningXPathTransform( XmlDsigXPathTransform transform )
    {
        var content = transform.GetXml().ChildNodes;
        LoadInnerXml( content );

        // As the base class reads them: its own fields are private
        var element = content.OfType<XmlElement>().First();
        _xpath = element.InnerXml.Trim();
        _namespaces = new XmlNamespaceManager( new NameTable() );

        foreach ( XmlAttribute attr in element.Attributes )
        {
            if ( attr.Prefix == "xmlns" )
                _namespaces.AddNamespace( attr.LocalName, attr.Value );
        }
    }


    /// <summary>
    /// This transform in place of .NET's XPath transform; any other as it is.
    /// </summary>
    public static Transform Replace( Transform transform )
    {
        // Not for derived classes: they may do something else
        return transform.GetType() == typeof( XmlDsigXPathTransform )
            ? new PruningXPathTransform( (XmlDsigXPathTransform) transform )
            : transform;
    }


    /// <inheritdoc />
    public override Type[] OutputTypes => [ typeof( XmlNodeList ), typeof( XmlDocument ) ];


    /// <inheritdoc />
    public override void LoadInput( object obj )
    {
        _input = obj as XmlDocument;
        base.LoadInput( obj );
    }


    /// <inheritdoc />
    /// <remarks>
    /// Changes the input document: <see cref="SignedXml" /> gives transforms a
    /// copy of the document which it signs.
    /// </remarks>
    public override object GetOutput()
    {
        var document = _input;
        _input = null;

        if ( document == null )
            return base.GetOutput();

        // Before anything else: this also corrects what the base class returns
        JoinAllText( document );

        var excluded = new List<XmlNode>();

        if ( FindExcluded( document, document, Evaluate( document ), excluded ) == false )
            return base.GetOutput();

        var parents = new HashSet<XmlNode>( ReferenceEqualityComparer.Instance );

        foreach ( var node in excluded )
        {
            var parent = node.ParentNode!;
            parent.RemoveChild( node );

            if ( parent != document )
                parents.Add( parent );
        }

        foreach ( var parent in parents )
            JoinText( parent );

        return document;
    }


    /// <summary>
    /// The nodes for which the expression is true, found as the base class does.
    /// </summary>
    /// <remarks>
    /// Of several text nodes in a row, only the first one is found: the text must
    /// have been joined.
    /// </remarks>
    private HashSet<XmlNode> Evaluate( XmlDocument document )
    {
        var included = new HashSet<XmlNode>( ReferenceEqualityComparer.Instance );

        var navigator = document.CreateNavigator()!;
        var expression = navigator.Compile( "boolean(" + _xpath + ")" );
        expression.SetContext( _namespaces );

        var nodes = navigator.Select( "//. | //@*" );

        while ( nodes.MoveNext() == true )
        {
            if ( (bool) nodes.Current!.Evaluate( expression ) == true )
                included.Add( ( (IHasXmlNode) nodes.Current ).GetNode() );
        }

        return included;
    }


    /// <summary>
    /// Finds the topmost excluded nodes below an included <paramref name="parent" />.
    /// </summary>
    /// <returns>
    /// <c>false</c> when removing those nodes would not give the same content as
    /// the list of included nodes.
    /// </returns>
    private static bool FindExcluded( XmlDocument document, XmlNode parent, HashSet<XmlNode> included, List<XmlNode> excluded )
    {
        if ( included.Contains( parent ) == false )
            return false;

        for ( var node = parent.FirstChild; node != null; node = node.NextSibling )
        {
            switch ( node.NodeType )
            {
                // Not in the XPath data model, nor in the canonical form
                case XmlNodeType.XmlDeclaration:
                    continue;

                case XmlNodeType.DocumentType:
                case XmlNodeType.EntityReference:
                    return false;

                // Nor is whitespace outside the document element
                case XmlNodeType.Whitespace when parent == document:
                    continue;
            }

            if ( included.Contains( node ) == false )
            {
                if ( node == document.DocumentElement || HasIncluded( node, included ) == true )
                    return false;

                excluded.Add( node );
                continue;
            }

            if ( node is not XmlElement element )
                continue;

            if ( element.HasAttributes == true )
            {
                foreach ( XmlAttribute attr in element.Attributes )
                {
                    if ( attr.NamespaceURI == XmlnsNamespace )
                    {
                        // Always included, but for xmlns="", which XPath has no node for
                        if ( attr.Value.Length == 0 )
                            return false;
                    }
                    else if ( included.Contains( attr ) == false )
                    {
                        return false;
                    }
                }
            }

            if ( FindExcluded( document, element, included, excluded ) == false )
                return false;
        }

        return true;
    }


    /// <summary>
    /// Whether anything below an excluded node is included.
    /// </summary>
    private static bool HasIncluded( XmlNode excluded, HashSet<XmlNode> included )
    {
        if ( excluded is not XmlElement element )
            return false;

        if ( element.HasAttributes == true )
        {
            foreach ( XmlAttribute attr in element.Attributes )
            {
                if ( included.Contains( attr ) == true )
                    return true;
            }
        }

        for ( var node = element.FirstChild; node != null; node = node.NextSibling )
        {
            if ( included.Contains( node ) == true || HasIncluded( node, included ) == true )
                return true;
        }

        return false;
    }


    /// <summary>
    /// Joins each run of text nodes below <paramref name="parent" />.
    /// </summary>
    private static void JoinAllText( XmlNode parent )
    {
        if ( parent is XmlElement )
            JoinText( parent );

        for ( var node = parent.FirstChild; node != null; node = node.NextSibling )
        {
            if ( node is XmlElement )
                JoinAllText( node );
        }
    }


    /// <summary>
    /// Joins each run of text nodes which removing nodes left in <paramref name="parent" />:
    /// another XPath transform would otherwise find only the first one.
    /// </summary>
    private static void JoinText( XmlNode parent )
    {
        var node = parent.FirstChild;

        while ( node != null )
        {
            var next = node.NextSibling;

            if ( IsText( node ) == false || IsText( next ) == false )
            {
                node = next;
                continue;
            }

            var text = new StringBuilder( node.Value );

            while ( IsText( next ) == true )
            {
                text.Append( next!.Value );

                var following = next.NextSibling;
                parent.RemoveChild( next );
                next = following;
            }

            parent.ReplaceChild( parent.OwnerDocument!.CreateTextNode( text.ToString() ), node );
            node = next;
        }
    }


    /// <summary />
    private static bool IsText( XmlNode? node )
    {
        return node?.NodeType is XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace;
    }
}
