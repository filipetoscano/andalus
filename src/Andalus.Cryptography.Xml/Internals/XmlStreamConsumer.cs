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

        var buffer = new char[ ChunkSize ];

        cancellationToken.ThrowIfCancellationRequested();

        while ( await reader.ReadAsync().ConfigureAwait( false ) == true )
        {
            switch ( reader.NodeType )
            {
                case XmlNodeType.Element:
                    var depth = reader.Depth;
                    var isEmpty = reader.IsEmptyElement;

                    StartElement( reader, depth );

                    if ( isEmpty == true )
                        EndElement( depth, isEmpty );

                    break;

                case XmlNodeType.EndElement:
                    EndElement( reader.Depth, isEmpty: false );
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

            if ( MustFlush == true )
            {
                cancellationToken.ThrowIfCancellationRequested();
                await FlushAsync( cancellationToken ).ConfigureAwait( false );
            }
        }

        await FlushAsync( cancellationToken ).ConfigureAwait( false );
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
