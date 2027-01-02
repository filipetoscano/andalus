using System.Buffers;
using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Canonical form, without comments, of a whole document which is read one node at
/// a time.
/// </summary>
/// <remarks>
/// Canonical XML 1.0 and 1.1 are the same for a whole document: they only differ in
/// how they treat part of one. .NET has an exclusive one in <see cref="XmlDictionaryWriter" />,
/// but it does not accept processing instructions.
/// </remarks>
internal sealed class StreamingCanonicalizer
{
    private const string XmlNamespace = "http://www.w3.org/XML/1998/namespace";
    private const string XmlnsNamespace = "http://www.w3.org/2000/xmlns/";

    private static readonly SearchValues<char> _textEscapes = SearchValues.Create( "&<>\r" );
    private static readonly SearchValues<char> _attributeEscapes = SearchValues.Create( "&<\"\t\n\r" );
    private static readonly SearchValues<char> _dataEscapes = SearchValues.Create( "\r" );

    private byte[] _output = new byte[ 64 * 1024 ];
    private int _written;

    /// <summary>
    /// Elements which are open: name, and how many items of <see cref="_changes" /> to undo.
    /// </summary>
    private readonly Stack<(string Prefix, string LocalName, int Changes)> _elements = new();

    /// <summary>
    /// Namespace declarations in effect in the output, by prefix.
    /// </summary>
    private readonly Dictionary<string, string> _rendered = new() { [ "" ] = "" };

    /// <summary>
    /// What <see cref="_rendered" /> had before each declaration.
    /// </summary>
    private readonly Stack<(string Prefix, string? Previous)> _changes = new();

    // Of the element being written
    private readonly List<(string Namespace, string LocalName, string Prefix, string Value)> _attributes = new();
    private readonly List<(string Prefix, string Namespace)> _declarations = new();

    private readonly bool _isInclusive;
    private bool _isRootClosed;


    /// <summary />
    /// <param name="isInclusive">
    /// Whether all namespace declarations are kept, as in Canonical XML; otherwise,
    /// only those in use, as in Exclusive Canonical XML.
    /// </param>
    public StreamingCanonicalizer( bool isInclusive )
    {
        _isInclusive = isInclusive;
    }


    /// <summary>
    /// What was written since <see cref="Clear" />.
    /// </summary>
    public ReadOnlyMemory<byte> Written => _output.AsMemory( 0, _written );


    /// <summary />
    public void Clear() => _written = 0;


    /// <summary>
    /// Writes the start tag of the element which the reader is at.
    /// </summary>
    public void StartElement( XmlReader reader )
    {
        var prefix = reader.Prefix;
        var localName = reader.LocalName;
        var changes = 0;

        _attributes.Clear();
        _declarations.Clear();


        /*
         * When exclusive, only the prefixes which the element itself uses are
         * declared, where they are first used. When inclusive, those which it
         * declares. The default namespace does not apply to attributes.
         */
        Declare( prefix, reader.NamespaceURI );

        while ( reader.MoveToNextAttribute() == true )
        {
            var ns = reader.NamespaceURI;

            if ( ns == XmlnsNamespace )
            {
                if ( _isInclusive == true )
                    Declare( reader.Prefix.Length == 0 ? "" : reader.LocalName, reader.Value );

                continue;
            }

            _attributes.Add( (ns, reader.LocalName, reader.Prefix, reader.Value) );

            if ( ns.Length > 0 )
                Declare( reader.Prefix, ns );
        }

        reader.MoveToElement();


        /*
         *
         */
        WriteRaw( "<" );
        WriteName( prefix, localName );

        if ( _declarations.Count > 1 )
            _declarations.Sort( static ( a, b ) => string.CompareOrdinal( a.Prefix, b.Prefix ) );

        foreach ( var (declared, ns) in _declarations )
        {
            _changes.Push( (declared, _rendered.GetValueOrDefault( declared )) );
            _rendered[ declared ] = ns;
            changes++;

            WriteRaw( declared.Length == 0 ? " xmlns" : " xmlns:" );
            WriteRaw( declared );
            WriteRaw( "=\"" );
            WriteEscaped( ns, _attributeEscapes );
            WriteRaw( "\"" );
        }

        if ( _attributes.Count > 1 )
        {
            _attributes.Sort( static ( a, b ) => string.CompareOrdinal( a.Namespace, b.Namespace ) is var order and not 0
                ? order
                : string.CompareOrdinal( a.LocalName, b.LocalName ) );
        }

        foreach ( var attribute in _attributes )
        {
            WriteRaw( " " );
            WriteName( attribute.Prefix, attribute.LocalName );
            WriteRaw( "=\"" );
            WriteEscaped( attribute.Value, _attributeEscapes );
            WriteRaw( "\"" );
        }

        WriteRaw( ">" );
        _elements.Push( (prefix, localName, changes) );
    }


    /// <summary>
    /// Writes the end tag of the last element started.
    /// </summary>
    public void EndElement()
    {
        var (prefix, localName, changes) = _elements.Pop();

        WriteRaw( "</" );
        WriteName( prefix, localName );
        WriteRaw( ">" );

        for ( ; changes > 0; changes-- )
        {
            var (declared, previous) = _changes.Pop();

            if ( previous == null )
                _rendered.Remove( declared );
            else
                _rendered[ declared ] = previous;
        }

        _isRootClosed = _elements.Count == 0;
    }


    /// <summary>
    /// Writes text, or part of it: surrogate pairs must not be split.
    /// </summary>
    public void Text( ReadOnlySpan<char> text )
    {
        // White space outside of the document element is not part of the canonical form
        if ( _elements.Count > 0 )
            WriteEscaped( text, _textEscapes );
    }


    /// <summary />
    public void ProcessingInstruction( string target, string data )
    {
        if ( _isRootClosed == true )
            WriteRaw( "\n" );

        WriteRaw( "<?" );
        WriteRaw( target );

        if ( data.Length > 0 )
        {
            WriteRaw( " " );
            WriteEscaped( data, _dataEscapes );
        }

        WriteRaw( "?>" );

        if ( _isRootClosed == false && _elements.Count == 0 )
            WriteRaw( "\n" );
    }


    /// <summary>
    /// Adds a declaration for the prefix, unless one in effect is the same.
    /// </summary>
    private void Declare( string prefix, string ns )
    {
        // The xml prefix is never declared
        if ( ns == XmlNamespace )
            return;

        if ( _rendered.TryGetValue( prefix, out var rendered ) == true && rendered == ns )
            return;

        // A prefix has a single namespace within an element
        foreach ( var declaration in _declarations )
        {
            if ( declaration.Prefix == prefix )
                return;
        }

        _declarations.Add( (prefix, ns) );
    }


    /// <summary />
    private void WriteName( string prefix, string localName )
    {
        if ( prefix.Length > 0 )
        {
            WriteRaw( prefix );
            WriteRaw( ":" );
        }

        WriteRaw( localName );
    }


    /// <summary />
    private void WriteEscaped( ReadOnlySpan<char> text, SearchValues<char> escapes )
    {
        int i;

        while ( ( i = text.IndexOfAny( escapes ) ) >= 0 )
        {
            WriteRaw( text[ ..i ] );

            WriteRaw( text[ i ] switch
            {
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
                '"' => "&quot;",
                '\t' => "&#x9;",
                '\n' => "&#xA;",
                _ => "&#xD;",
            } );

            text = text[ ( i + 1 ).. ];
        }

        WriteRaw( text );
    }


    /// <summary />
    private void WriteRaw( ReadOnlySpan<char> text )
    {
        // The most that UTF-8 takes: counting first would be slower, for short text
        var size = _written + text.Length * 3;

        if ( size > _output.Length )
            Array.Resize( ref _output, Math.Max( size, _output.Length * 2 ) );

        _written += Encoding.UTF8.GetBytes( text, _output.AsSpan( _written ) );
    }
}
