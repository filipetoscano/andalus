using System.Runtime.CompilerServices;
using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Reads only the parts of a document which a placement needs, lets it place the
/// signature there, and finds what it added.
/// </summary>
/// <remarks>
/// What is left out has a processing instruction in its place: something added next to
/// it could otherwise go on either side.
/// </remarks>
internal sealed class PlacementSkeleton : XmlStreamConsumer
{
    private const string NotSupported = "which is not supported when streaming: use XmlDigSig.";

    private readonly IEnvelopedSignaturePlacement _placement;
    private readonly XmlDocument _document = new() { PreserveWhitespace = true };

    /// <summary>
    /// What was left out: how many nodes, as <see cref="XmlStreamConsumer.Node" /> counts.
    /// </summary>
    private readonly Dictionary<XmlNode, long> _omitted = new( ReferenceEqualityComparer.Instance );

    /// <summary>
    /// What the placement added, without what is within it.
    /// </summary>
    private readonly HashSet<XmlNode> _added = new( ReferenceEqualityComparer.Instance );

    private readonly StringBuilder _text = new();

    /// <summary>
    /// Open element: <c>null</c> outside the document element.
    /// </summary>
    private XmlElement? _current;

    /// <summary>
    /// Depth from which all is left out, while it is.
    /// </summary>
    private int? _omitFrom;

    private long _root;
    private long _textNode = -1;
    private bool _isTextOmitted;


    /// <summary />
    private PlacementSkeleton( IEnvelopedSignaturePlacement placement )
    {
        _placement = placement;
    }


    /// <summary />
    /// <param name="input">Document, which is read from where the stream is at.</param>
    /// <param name="placement">Placement.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="NotSupportedException">
    /// The placement does not only add to the document.
    /// </exception>
    public static async Task<Insertions> PlaceAsync( Stream input, IEnvelopedSignaturePlacement placement, CancellationToken cancellationToken )
    {
        var skeleton = new PlacementSkeleton( placement );
        await skeleton.ReadAsync( input, cancellationToken ).ConfigureAwait( false );

        return skeleton.Place();
    }


    /// <inheritdoc />
    protected override void StartElement( XmlReader reader, int depth )
    {
        EndText();

        if ( _omitFrom != null )
        {
            Omit();
            return;
        }

        var needs = depth == 1
            ? _placement.GetNeeds( new XmlQualifiedName( reader.LocalName, reader.NamespaceURI ) )
            : PlacementNeeds.Content;

        if ( needs == PlacementNeeds.None )
        {
            _omitFrom = depth;
            Omit();
            return;
        }

        var element = _document.CreateElement( reader.Prefix, reader.LocalName, reader.NamespaceURI );

        while ( reader.MoveToNextAttribute() == true )
        {
            var attribute = _document.CreateAttribute( reader.Prefix, reader.LocalName, reader.NamespaceURI );
            attribute.Value = reader.Value;
            element.SetAttributeNode( attribute );
        }

        reader.MoveToElement();

        if ( depth == 0 )
            _root = this.Node;

        ( (XmlNode?) _current ?? _document ).AppendChild( element );
        _current = element;

        if ( needs == PlacementNeeds.Element )
            _omitFrom = depth + 1;
    }


    /// <inheritdoc />
    protected override void EndElement( int depth, bool isEmpty )
    {
        EndText();

        if ( depth >= _omitFrom )
        {
            Omit();

            if ( depth == _omitFrom && depth == 1 )
                _omitFrom = null;

            return;
        }

        _omitFrom = null;
        _current = _current!.ParentNode as XmlElement;
    }


    /// <inheritdoc />
    protected override void Text( char[] buffer, int count )
    {
        // In one or more parts
        if ( _textNode != this.Node )
            StartText();

        if ( _isTextOmitted == false && _current != null )
            _text.Append( buffer, 0, count );
    }


    /// <inheritdoc />
    protected override void StartCData() => StartText();


    /// <inheritdoc />
    protected override void EndCData()
    {
        if ( _isTextOmitted == true )
            return;

        _current!.AppendChild( _document.CreateCDataSection( _text.ToString() ) );
        _text.Clear();
    }


    /// <summary />
    private void StartText()
    {
        EndText();

        _textNode = this.Node;
        _isTextOmitted = IsOmitted();

        if ( _isTextOmitted == true )
            Omit();
    }


    /// <summary>
    /// Adds the last text node, which ends where another node starts.
    /// </summary>
    private void EndText()
    {
        if ( _text.Length == 0 )
            return;

        _current!.AppendChild( _document.CreateTextNode( _text.ToString() ) );
        _text.Clear();
    }


    /// <inheritdoc />
    protected override void ProcessingInstruction( string target, string data ) => Append( () => _document.CreateProcessingInstruction( target, data ) );


    /// <inheritdoc />
    protected override void Comment( string value ) => Append( () => _document.CreateComment( value ) );


    /// <summary />
    private void Append( Func<XmlNode> create )
    {
        EndText();

        if ( IsOmitted() == true )
            Omit();
        else
            _current?.AppendChild( create() );
    }


    /// <summary>
    /// Whether a node which is not an element is left out. So is what follows something
    /// else which was: otherwise there would be white space for each element of the
    /// document.
    /// </summary>
    private bool IsOmitted()
    {
        return _omitFrom != null
            || ( _current?.LastChild is { } last && _omitted.ContainsKey( last ) == true );
    }


    /// <summary>
    /// Leaves out the current node.
    /// </summary>
    private void Omit()
    {
        if ( _current!.LastChild is not { } last || _omitted.ContainsKey( last ) == false )
        {
            last = _document.CreateProcessingInstruction( "omitted", "" );
            _current.AppendChild( last );
            _omitted.Add( last, 0 );
        }

        _omitted[ last ]++;
    }


    /// <summary />
    private Insertions Place()
    {
        var insertions = new Insertions();

        _document.NodeInserting += ( _, e ) =>
        {
            // Attributes of an element, and the value of an attribute
            if ( ( e.Node is XmlAttribute || e.NewParent is XmlAttribute ) && IsOriginal( e.NewParent ) == true )
                throw Changed();
        };

        _document.NodeInserted += ( _, e ) =>
        {
            if ( IsOriginal( e.NewParent ) == true )
                _added.Add( e.Node! );
        };

        _document.NodeChanging += ( _, e ) =>
        {
            if ( IsOriginal( e.Node ) == true )
                throw Changed();
        };

        _document.NodeRemoving += ( _, e ) =>
        {
            if ( _added.Remove( e.Node! ) == false && IsOriginal( e.Node ) == true )
                throw Changed();
        };


        /*
         * 
         */
        var signature = _document.CreateElement( insertions.SignaturePrefix, "Signature", XmlNs.DigSig );

        _placement.PreSignature( _document );
        _placement.PlaceSignature( _document, signature );

        if ( IsInDocument( signature ) == false )
            throw new InvalidOperationException( "The placement did not place the signature in the document." );

        if ( signature.HasChildNodes == true || signature.HasAttributes == true )
            throw new NotSupportedException( $"The placement changes the signature, {NotSupported}" );

        if ( _document.ChildNodes.Cast<XmlNode>().Any( _added.Contains ) == true )
            throw new NotSupportedException( $"The placement adds to the document outside the document element, {NotSupported}" );

        var node = _root;
        Find( _document.DocumentElement!, 0, ref node, insertions );

        return insertions;
    }


    /// <summary>
    /// Finds what was added within an element which was not.
    /// </summary>
    private void Find( XmlElement element, int depth, ref long node, Insertions insertions )
    {
        RuntimeHelpers.EnsureSufficientExecutionStack();
        Dictionary<string, string>? namespaces = null;

        node++;

        for ( var child = element.FirstChild; child != null; child = child.NextSibling )
        {
            if ( _added.Contains( child ) == true )
            {
                namespaces ??= ElementDigest.GetNamespacesInScope( element );
                insertions.Add( node, new Insertions.Fragment( depth + 1, ToXml( child, namespaces ) ) );
            }
            else if ( _omitted.TryGetValue( child, out var count ) == true )
                node += count;
            else if ( child is XmlElement original )
                Find( original, depth + 1, ref node, insertions );
            else
                node++;
        }

        node++;
    }


    /// <summary>
    /// A fragment with the node, as it is when an <see cref="XmlDocument" /> is written
    /// and read again: nodes from a file keep its line endings in memory, but these are
    /// then line feeds.
    /// </summary>
    private static string ToXml( XmlNode node, Dictionary<string, string> namespaces )
    {
        var xml = new StringBuilder();

        using ( var reader = XmlReader.Create( new StringReader( node.OuterXml ), new XmlReaderSettings() { ConformanceLevel = ConformanceLevel.Fragment } ) )
        using ( var writer = XmlWriter.Create( xml, new XmlWriterSettings()
        {
            OmitXmlDeclaration = true,
            NewLineHandling = NewLineHandling.Entitize,

            // Those which the element around it has
            NamespaceHandling = NamespaceHandling.OmitDuplicates,
        } ) )
        {
            new SignatureContext().WriteStart( writer, namespaces );
            reader.Read();

            while ( reader.EOF == false )
                writer.WriteNode( reader, defattr: true );

            writer.WriteEndElement();
        }

        return xml.ToString();
    }


    /// <summary>
    /// Whether a node is in the document, and was before the placement.
    /// </summary>
    private bool IsOriginal( XmlNode? node )
    {
        for ( ; node != null; node = Parent( node ) )
        {
            if ( _added.Contains( node ) == true )
                return false;

            if ( node == _document )
                return true;
        }

        return false;
    }


    /// <summary />
    private bool IsInDocument( XmlNode? node )
    {
        while ( node != null && node != _document )
            node = Parent( node );

        return node != null;
    }


    /// <summary />
    private static XmlNode? Parent( XmlNode node ) => node is XmlAttribute attribute ? attribute.OwnerElement : node.ParentNode;


    /// <summary />
    private static NotSupportedException Changed()
    {
        return new NotSupportedException( $"The placement changes what the document already has, rather than only adding to it, {NotSupported}" );
    }
}
