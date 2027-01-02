using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Receives the nodes of a document while it is read, without keeping it in memory.
/// </summary>
internal abstract class XmlStreamConsumer
{
    /// <summary>
    /// Characters of text which are read at a time.
    /// </summary>
    internal const int ChunkSize = 8 * 1024;


    /// <summary>
    /// What is received as if the document had it.
    /// </summary>
    public Insertions? Insertions { get; init; }

    /// <summary>
    /// Position of the current node in the document, where the start and end of each
    /// element count as one each, also of empty ones. Without insertions.
    /// </summary>
    protected long Node { get; private set; }


    /// <summary />
    /// <param name="reader">
    /// Reader, at the element. It can be moved to its attributes, and must then be
    /// moved back.
    /// </param>
    /// <param name="depth">Depth of the element: zero for the document element.</param>
    protected abstract void StartElement( XmlReader reader, int depth );

    /// <summary>
    /// Also called for empty elements.
    /// </summary>
    protected abstract void EndElement( int depth, bool isEmpty );

    /// <summary>
    /// Text, CDATA or white space, in one or more parts. None splits a surrogate pair.
    /// </summary>
    protected abstract void Text( char[] buffer, int count );

    /// <summary />
    protected abstract void ProcessingInstruction( string target, string data );

    /// <summary />
    protected virtual void Comment( string value )
    {
    }

    /// <summary />
    protected virtual void Declaration( string? standalone )
    {
    }

    /// <summary />
    protected virtual void StartCData()
    {
    }

    /// <summary />
    protected virtual void EndCData()
    {
    }

    /// <summary>
    /// Where the signature is added, when there are <see cref="Insertions" />.
    /// </summary>
    /// <param name="namespaces">Namespaces there, by prefix.</param>
    protected virtual void Signature( IDictionary<string, string> namespaces )
    {
    }

    /// <summary>
    /// Whether there is enough output to call <see cref="FlushAsync" />.
    /// </summary>
    protected virtual bool MustFlush => false;

    /// <summary>
    /// Called too at the end of the document.
    /// </summary>
    protected virtual ValueTask FlushAsync( CancellationToken cancellationToken ) => ValueTask.CompletedTask;


    /// <summary>
    /// Reads the document, from where the stream is at, which is left open.
    /// </summary>
    /// <exception cref="XmlException">
    /// The document is not well-formed, or has a document type declaration (DTD).
    /// </exception>
    public async Task ReadAsync( Stream input, CancellationToken cancellationToken )
    {
        using var reader = XmlReader.Create( input, new XmlReaderSettings()
        {
            Async = true,
            CloseInput = false,

            // Could give elements default attributes, which are not digested
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
        } );

        cancellationToken.ThrowIfCancellationRequested();

        await ReadNodesAsync( reader, new char[ ChunkSize ], fragment: null, cancellationToken ).ConfigureAwait( false );
        await FlushAsync( cancellationToken ).ConfigureAwait( false );
    }


    /// <summary />
    /// <param name="reader">Reader of the document, or of a fragment.</param>
    /// <param name="buffer">For text.</param>
    /// <param name="fragment">Fragment, when it is one: the element around it is left out.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    private async Task ReadNodesAsync( XmlReader reader, char[] buffer, Insertions.Fragment? fragment, CancellationToken cancellationToken )
    {
        while ( await reader.ReadAsync().ConfigureAwait( false ) == true )
        {
            if ( fragment == null )
                await InsertAsync( buffer, cancellationToken ).ConfigureAwait( false );

            else if ( reader.Depth == 0 )
                continue;

            switch ( reader.NodeType )
            {
                case XmlNodeType.Element:
                    if ( fragment != null && reader.Prefix == this.Insertions!.SignaturePrefix )
                    {
                        Signature( this.Insertions.GetNamespaces( reader ) );
                        break;
                    }

                    var depth = fragment == null ? reader.Depth : fragment.Depth + reader.Depth - 1;
                    var isEmpty = reader.IsEmptyElement;

                    StartElement( reader, depth );

                    if ( depth == 0 && this.Insertions?.IsFirst == true )
                        Signature( this.Insertions.GetNamespaces( reader ) );

                    if ( isEmpty == false )
                        break;

                    if ( fragment == null )
                    {
                        this.Node++;
                        await InsertAsync( buffer, cancellationToken ).ConfigureAwait( false );
                    }

                    if ( depth == 0 && this.Insertions?.IsLast == true )
                        Signature( this.Insertions.GetNamespaces( reader ) );

                    EndElement( depth, isEmpty );
                    break;

                case XmlNodeType.EndElement:
                    var endDepth = fragment == null ? reader.Depth : fragment.Depth + reader.Depth - 1;

                    if ( endDepth == 0 && this.Insertions?.IsLast == true )
                        Signature( this.Insertions.GetNamespaces( reader ) );

                    EndElement( endDepth, isEmpty: false );
                    break;

                case XmlNodeType.Text:
                case XmlNodeType.Whitespace:
                case XmlNodeType.SignificantWhitespace:
                    await ReadTextAsync( reader, buffer, cancellationToken ).ConfigureAwait( false );
                    break;

                case XmlNodeType.CDATA:
                    StartCData();
                    await ReadTextAsync( reader, buffer, cancellationToken ).ConfigureAwait( false );
                    EndCData();
                    break;

                case XmlNodeType.ProcessingInstruction:
                    ProcessingInstruction( reader.Name, await reader.GetValueAsync().ConfigureAwait( false ) );
                    break;

                case XmlNodeType.Comment:
                    Comment( await reader.GetValueAsync().ConfigureAwait( false ) );
                    break;

                case XmlNodeType.XmlDeclaration:
                    Declaration( reader.GetAttribute( "standalone" ) );
                    break;

                default:
                    throw new XmlException( $"Unexpected {reader.NodeType} in the document." );
            }

            if ( fragment == null )
                this.Node++;

            if ( MustFlush == true )
            {
                cancellationToken.ThrowIfCancellationRequested();
                await FlushAsync( cancellationToken ).ConfigureAwait( false );
            }
        }
    }


    /// <summary>
    /// Reads what is added before the current node, if anything.
    /// </summary>
    private async ValueTask InsertAsync( char[] buffer, CancellationToken cancellationToken )
    {
        if ( this.Insertions == null || this.Insertions.Fragments.TryGetValue( this.Node, out var fragments ) == false )
            return;

        foreach ( var fragment in fragments )
        {
            using var reader = XmlReader.Create( new StringReader( fragment.Xml ), new XmlReaderSettings() { Async = true } );
            await ReadNodesAsync( reader, buffer, fragment, cancellationToken ).ConfigureAwait( false );
        }
    }


    /// <summary />
    private async ValueTask ReadTextAsync( XmlReader reader, char[] buffer, CancellationToken cancellationToken )
    {
        // High surrogate at the end of the last part, which waits for the low one
        var kept = 0;
        int read;

        while ( ( read = await reader.ReadValueChunkAsync( buffer, kept, buffer.Length - kept ).ConfigureAwait( false ) ) > 0 )
        {
            var count = kept + read;
            kept = char.IsHighSurrogate( buffer[ count - 1 ] ) ? 1 : 0;

            if ( count > kept )
                Text( buffer, count - kept );

            if ( kept > 0 )
                buffer[ 0 ] = buffer[ count - 1 ];

            if ( MustFlush == true )
            {
                cancellationToken.ThrowIfCancellationRequested();
                await FlushAsync( cancellationToken ).ConfigureAwait( false );
            }
        }
    }


    /// <summary />
    protected static bool IsSignature( XmlReader reader )
    {
        return reader.LocalName == "Signature" && reader.NamespaceURI == XmlNs.DigSig;
    }
}
