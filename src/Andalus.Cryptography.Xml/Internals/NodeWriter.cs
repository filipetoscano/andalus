using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Writes a document again, as it is read.
/// </summary>
internal abstract class NodeWriter : XmlStreamConsumer
{
    /// <summary>
    /// Entitize: a carriage return which was written as a character reference would
    /// otherwise be read back as a line feed.
    /// </summary>
    protected static XmlWriterSettings Settings( bool omitDeclaration ) => new()
    {
        Encoding = new UTF8Encoding( encoderShouldEmitUTF8Identifier: false ),
        NewLineHandling = NewLineHandling.Entitize,
        OmitXmlDeclaration = omitDeclaration,
        CloseOutput = false,
    };


    /// <summary>
    /// Where nodes are written to: <c>null</c> to leave them out.
    /// </summary>
    protected abstract XmlWriter? Writer { get; }


    /// <inheritdoc />
    protected override void StartElement( XmlReader reader, int depth )
    {
        if ( this.Writer is not { } writer )
            return;

        writer.WriteStartElement( reader.Prefix, reader.LocalName, reader.NamespaceURI );
        writer.WriteAttributes( reader, defattr: true );
    }


    /// <inheritdoc />
    protected override void EndElement( int depth, bool isEmpty )
    {
        if ( isEmpty == true )
            this.Writer?.WriteEndElement();
        else
            this.Writer?.WriteFullEndElement();
    }


    /// <inheritdoc />
    protected override void Text( char[] buffer, int count ) => this.Writer?.WriteChars( buffer, 0, count );


    /// <inheritdoc />
    protected override void ProcessingInstruction( string target, string data ) => this.Writer?.WriteProcessingInstruction( target, data );


    /// <inheritdoc />
    protected override void Comment( string value ) => this.Writer?.WriteComment( value );
}
