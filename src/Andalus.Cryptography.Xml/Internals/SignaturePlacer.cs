using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Copies a document, in UTF-8, with a signature, and what its placement adds.
/// </summary>
internal sealed class SignaturePlacer : NodeWriter, IDisposable
{
    private const int FlushSize = 64 * 1024;

    private readonly Stream _output;
    private readonly string _signature;

    /// <summary>
    /// Written to <see cref="_output" /> from time to time, asynchronously.
    /// </summary>
    private readonly MemoryStream _pending = new();
    private XmlWriter? _writer;
    private bool _isCData;
    private bool _isInRoot;


    /// <summary />
    public SignaturePlacer( Stream output, string signature )
    {
        _output = output;
        _signature = signature;
    }


    /// <inheritdoc />
    protected override XmlWriter Writer => _writer ??= XmlWriter.Create( _pending, Settings( omitDeclaration: true ) );


    /// <inheritdoc />
    protected override void Declaration( string? standalone )
    {
        _writer = XmlWriter.Create( _pending, Settings( omitDeclaration: false ) );

        if ( standalone != null )
            _writer.WriteStartDocument( standalone == "yes" );
        else
            _writer.WriteStartDocument();
    }


    /// <inheritdoc />
    protected override void StartElement( XmlReader reader, int depth )
    {
        base.StartElement( reader, depth );

        if ( depth == 0 )
        {
            _isInRoot = true;
        }
    }


    /// <inheritdoc />
    protected override void Signature( IDictionary<string, string> namespaces ) => this.Writer.WriteRaw( _signature );


    /// <inheritdoc />
    protected override void EndElement( int depth, bool isEmpty )
    {
        base.EndElement( depth, isEmpty );

        if ( depth == 0 )
            _isInRoot = false;
    }


    /// <inheritdoc />
    protected override void Text( char[] buffer, int count )
    {
        if ( _isCData == true )
            this.Writer.WriteRaw( buffer, 0, count );
        else if ( _isInRoot == true )
            base.Text( buffer, count );
        else
            this.Writer.WriteWhitespace( new string( buffer, 0, count ) );
    }


    /// <summary>
    /// Raw, since a CDATA section can only be written at once otherwise. What was
    /// read from one cannot have its end.
    /// </summary>
    protected override void StartCData()
    {
        this.Writer.WriteRaw( "<![CDATA[" );
        _isCData = true;
    }


    /// <inheritdoc />
    protected override void EndCData()
    {
        this.Writer.WriteRaw( "]]>" );
        _isCData = false;
    }


    /// <inheritdoc />
    protected override bool MustFlush => _pending.Length >= FlushSize;


    /// <inheritdoc />
    protected override async ValueTask FlushAsync( CancellationToken cancellationToken )
    {
        this.Writer.Flush();

        await _output.WriteAsync( _pending.GetBuffer().AsMemory( 0, (int) _pending.Length ), cancellationToken ).ConfigureAwait( false );
        _pending.SetLength( 0 );
    }


    /// <summary />
    public void Dispose() => _writer?.Dispose();
}
