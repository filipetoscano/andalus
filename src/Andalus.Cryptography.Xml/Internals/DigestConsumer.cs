using System.Security.Cryptography;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Digests the canonical form of a document: as a whole, or as signed by each of the
/// enveloped signatures in it, which leaves out that signature.
/// </summary>
internal sealed class DigestConsumer : XmlStreamConsumer, IDisposable
{
    private const int FlushSize = 32 * 1024;

    private readonly ExclusiveCanonicalizer _canonicalizer = new();
    private readonly List<(int? Signature, HashAlgorithmName Algorithm, IncrementalHash Hash)> _digests = new();

    /// <summary>
    /// Signatures which are open, from the outermost: index, and depth.
    /// </summary>
    private readonly List<(int Index, int Depth)> _open = new();
    private int _signatures;

    private readonly Stream? _content;
    private readonly MemoryStream _pending = new();


    /// <summary />
    /// <param name="content">
    /// Receives the canonical form of the document without any signature, when given.
    /// </param>
    public DigestConsumer( Stream? content = null )
    {
        _content = content;
    }


    /// <summary>
    /// Id which no element may have.
    /// </summary>
    public string? ReservedId { get; init; }


    /// <summary>
    /// Adds a digest to compute.
    /// </summary>
    /// <param name="algorithm">Hash algorithm.</param>
    /// <param name="signature">
    /// Signature to leave out, by its position among those in the document; <c>null</c>
    /// for none.
    /// </param>
    public void Add( HashAlgorithmName algorithm, int? signature = null )
    {
        if ( _digests.Any( x => x.Signature == signature && x.Algorithm == algorithm ) == false )
            _digests.Add( (signature, algorithm, IncrementalHash.CreateHash( algorithm )) );
    }


    /// <summary>
    /// Digest which was added, once the document is read.
    /// </summary>
    public byte[] Get( HashAlgorithmName algorithm, int? signature = null )
    {
        return _digests.Single( x => x.Signature == signature && x.Algorithm == algorithm ).Hash.GetCurrentHash();
    }


    /// <inheritdoc />
    protected override void StartElement( XmlReader reader, int depth )
    {
        if ( this.ReservedId != null )
            CheckIds( reader );

        if ( IsSignature( reader ) == true )
        {
            Drain();
            _open.Add( (_signatures++, depth) );
        }

        _canonicalizer.StartElement( reader );
    }


    /// <inheritdoc />
    protected override void EndElement( int depth, bool isEmpty )
    {
        _canonicalizer.EndElement();

        if ( _open.Count > 0 && _open[ ^1 ].Depth == depth )
        {
            Drain();
            _open.RemoveAt( _open.Count - 1 );
        }
    }


    /// <inheritdoc />
    protected override void Text( char[] buffer, int count ) => _canonicalizer.Text( buffer.AsSpan( 0, count ) );


    /// <inheritdoc />
    protected override void ProcessingInstruction( string target, string data ) => _canonicalizer.ProcessingInstruction( target, data );


    /// <inheritdoc />
    protected override bool MustFlush => _canonicalizer.Written.Length >= FlushSize || _pending.Length >= FlushSize;


    /// <inheritdoc />
    protected override async ValueTask FlushAsync( CancellationToken cancellationToken )
    {
        Drain();

        if ( _content != null && _pending.Length > 0 )
        {
            await _content.WriteAsync( _pending.GetBuffer().AsMemory( 0, (int) _pending.Length ), cancellationToken ).ConfigureAwait( false );
            _pending.SetLength( 0 );
        }
    }


    /// <summary>
    /// Adds what was written so far to the digests of the signatures which are not
    /// open: each leaves out only itself.
    /// </summary>
    private void Drain()
    {
        var written = _canonicalizer.Written.Span;

        if ( written.Length == 0 )
            return;

        foreach ( var digest in _digests )
        {
            if ( IsOpen( digest.Signature ) == false )
                digest.Hash.AppendData( written );
        }

        if ( _content != null && _open.Count == 0 )
            _pending.Write( written );

        _canonicalizer.Clear();
    }


    /// <summary />
    private bool IsOpen( int? signature )
    {
        foreach ( var (index, _) in _open )
        {
            if ( index == signature )
                return true;
        }

        return false;
    }


    /// <summary />
    private void CheckIds( XmlReader reader )
    {
        while ( reader.MoveToNextAttribute() == true )
        {
            // The attributes which SignedXml resolves #id references against
            if ( reader.Name is "Id" or "id" or "ID" && reader.Value == this.ReservedId )
                throw new ArgumentException( $"The document already has an element with id '{this.ReservedId}': each signature needs its own PropertiesId." );
        }

        reader.MoveToElement();
    }


    /// <summary />
    public void Dispose()
    {
        foreach ( var digest in _digests )
            digest.Hash.Dispose();
    }
}
