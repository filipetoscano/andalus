using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Takes the signatures out of a document: they are small, so they are kept in memory.
/// </summary>
/// <remarks>
/// Each is in a document of its own, within an element which has what it takes from
/// those around it: see <see cref="SignatureContext" />.
/// </remarks>
internal sealed class SignatureCollector : NodeWriter
{
    /// <summary>
    /// Most characters which all signatures of a document can have: whoever wrote the
    /// document could otherwise make it take any amount of memory.
    /// </summary>
    internal const int MaxLength = 16 * 1024 * 1024;

    /// <summary>
    /// Most signatures in a document: each digests all of it.
    /// </summary>
    internal const int MaxSignatures = 100;

    /// <summary>
    /// Most levels of elements within a signature, since it is later read recursively.
    /// </summary>
    internal const int MaxDepth = 256;

    private readonly SignatureContext _context = new();
    private readonly StringBuilder _xml = new();
    private XmlWriter? _writer;
    private int _depth;
    private int _length;


    /// <summary>
    /// Signatures, in the order in which they start. Includes those within others.
    /// </summary>
    public List<XmlElement> Signatures { get; } = new();

    /// <summary>
    /// Whether the document element is a signature.
    /// </summary>
    public bool IsSignatureDocument { get; private set; }


    /// <inheritdoc />
    protected override XmlWriter? Writer => _writer;


    /// <inheritdoc />
    protected override void StartElement( XmlReader reader, int depth )
    {
        if ( _writer == null && IsSignature( reader ) == true )
        {
            _depth = depth;
            _xml.Clear();
            _writer = XmlWriter.Create( _xml, Settings( omitDeclaration: true ) );
            this.IsSignatureDocument |= depth == 0;

            if ( depth > 0 )
            {
                var namespaces = ( (IXmlNamespaceResolver) reader ).GetNamespacesInScope( XmlNamespaceScope.ExcludeXml );

                // Has those which the signature itself declares too, which makes no
                // difference to what is within it
                _context.WriteStart( _writer, namespaces );
            }
        }
        else if ( _writer == null )
        {
            _context.StartElement( reader, depth );
        }

        if ( _writer != null && depth - _depth > MaxDepth )
            throw new CryptographicException( $"A signature has more than {MaxDepth} levels of elements." );

        base.StartElement( reader, depth );
        CheckLength();
    }


    /// <inheritdoc />
    protected override void EndElement( int depth, bool isEmpty )
    {
        if ( _writer == null )
        {
            _context.EndElement( depth );
            return;
        }

        base.EndElement( depth, isEmpty );

        if ( depth != _depth )
            return;

        // The element around it
        if ( depth > 0 )
            _writer.WriteEndElement();

        // What the writer still had is only counted now
        _writer.Flush();
        CheckLength();

        _writer.Dispose();
        _writer = null;
        _length += _xml.Length;

        var document = new XmlDocument() { PreserveWhitespace = true, XmlResolver = null };
        document.LoadXml( _xml.ToString() );

        foreach ( XmlElement signature in document.SelectNodes( "//ds:Signature", XmlNs.CreateManager() )! )
        {
            if ( this.Signatures.Count == MaxSignatures )
                throw new CryptographicException( $"The document has more than {MaxSignatures} signatures." );

            this.Signatures.Add( signature );
        }
    }


    /// <inheritdoc />
    protected override void Text( char[] buffer, int count )
    {
        base.Text( buffer, count );
        CheckLength();
    }


    /// <summary />
    private void CheckLength()
    {
        if ( _writer != null && _length + _xml.Length > MaxLength )
            throw new CryptographicException( $"The signatures of the document have more than {MaxLength} characters." );
    }
}
