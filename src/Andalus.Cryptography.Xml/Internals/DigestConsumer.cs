using System.Security.Cryptography;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// A digest of a document.
/// </summary>
/// <param name="Algorithm">Hash algorithm.</param>
/// <param name="IsInclusive">Canonicalization: see <see cref="StreamingCanonicalizer" />.</param>
/// <param name="Signature">
/// Signature which is left out, by its position among those in the document; <c>null</c>
/// for none.
/// </param>
/// <param name="Exclusions">What XPath transforms leave out, in order.</param>
internal sealed record DocumentDigest( HashAlgorithmName Algorithm, bool IsInclusive, int? Signature = null, ExclusionRule[]? Exclusions = null );


/// <summary>
/// Digests the canonical form of a document: as a whole, or as signed by each of the
/// enveloped signatures in it, which leaves out that signature.
/// </summary>
internal sealed class DigestConsumer : XmlStreamConsumer, IDisposable
{
    private const int FlushSize = 32 * 1024;

    /// <summary>
    /// Most content which waits to be written, until it is known to be signed.
    /// </summary>
    internal const int MaxPending = 16 * 1024 * 1024;


    /// <summary />
    private sealed class State
    {
        public required DocumentDigest Digest { get; init; }
        public required IncrementalHash Hash;
        public ExclusionFilter? Filter { get; init; }
    }


    /// <summary>
    /// The canonical forms which the digests need: at most two.
    /// </summary>
    private readonly List<(bool IsInclusive, StreamingCanonicalizer Canonicalizer)> _forms = new();
    private readonly List<State> _digests = new();

    /// <summary>
    /// Those of <see cref="_digests" /> which leave anything out.
    /// </summary>
    private readonly List<State> _filtered = new();

    /// <summary>
    /// Signatures which are open, from the outermost: index, and depth.
    /// </summary>
    private readonly List<(int Index, int Depth)> _open = new();
    private int _signatures;

    /// <summary>
    /// What a signature would take from around it, until where it goes is found.
    /// </summary>
    private readonly SignatureContext _context = new();

    private readonly Stream? _content;
    private readonly MemoryStream _pending = new();


    /// <summary />
    /// <param name="content">
    /// Receives the canonical form of the document without any signature, nor anything
    /// which any of the digests leaves out, when given: that of the first digest.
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
    /// Document with a single element, which has what the signature in
    /// <see cref="XmlStreamConsumer.Insertions" /> takes from around it, once the
    /// document is read.
    /// </summary>
    public XmlDocument? Container { get; private set; }


    /// <summary>
    /// Adds a digest to compute.
    /// </summary>
    public void Add( DocumentDigest digest )
    {
        if ( _digests.Any( x => x.Digest == digest ) == true )
            return;

        var state = new State()
        {
            Digest = digest,
            Hash = IncrementalHash.CreateHash( digest.Algorithm ),
            Filter = digest.Exclusions is { Length: > 0 } rules ? new ExclusionFilter( rules ) : null,
        };

        _digests.Add( state );

        if ( state.Filter != null )
            _filtered.Add( state );

        if ( _forms.Any( x => x.IsInclusive == digest.IsInclusive ) == false )
            _forms.Add( (digest.IsInclusive, new StreamingCanonicalizer( digest.IsInclusive )) );
    }


    /// <summary>
    /// Digest which was added, once the document is read.
    /// </summary>
    public byte[] Get( DocumentDigest digest ) => _digests.Single( x => x.Digest == digest ).Hash.GetCurrentHash();


    /// <inheritdoc />
    protected override void StartElement( XmlReader reader, int depth )
    {
        if ( this.ReservedId != null )
            CheckIds( reader );

        if ( this.Insertions != null && this.Container == null )
            _context.StartElement( reader, depth );

        var isSignature = IsSignature( reader );
        var mustDrain = isSignature;

        foreach ( var state in _filtered )
            mustDrain |= state.Filter!.IsStart( reader );

        if ( mustDrain == true )
            Drain();

        if ( isSignature == true )
            _open.Add( (_signatures++, depth) );

        foreach ( var state in _filtered )
        {
            if ( IsOpen( state.Digest.Signature ) == false )
                state.Filter!.StartElement( reader, depth, state.Hash, _pending.Length );
        }

        foreach ( var (_, canonicalizer) in _forms )
            canonicalizer.StartElement( reader );
    }


    /// <inheritdoc />
    protected override void EndElement( int depth, bool isEmpty )
    {
        if ( this.Insertions != null && this.Container == null )
            _context.EndElement( depth );

        foreach ( var (_, canonicalizer) in _forms )
            canonicalizer.EndElement();

        var isSignature = _open.Count > 0 && _open[ ^1 ].Depth == depth;
        var mustDrain = isSignature;

        foreach ( var state in _filtered )
            mustDrain |= state.Filter!.IsEnd( depth );

        if ( mustDrain == true )
            Drain();

        foreach ( var state in _filtered )
        {
            // The transforms are not given the signature itself
            if ( IsOpen( state.Digest.Signature ) == true )
                continue;

            if ( state.Filter!.EndElement( depth, ref state.Hash ) is { } mark && mark < _pending.Length )
                _pending.SetLength( mark );
        }

        if ( isSignature == true )
            _open.RemoveAt( _open.Count - 1 );
    }


    /// <inheritdoc />
    protected override void Text( char[] buffer, int count )
    {
        foreach ( var state in _filtered )
        {
            if ( IsOpen( state.Digest.Signature ) == false )
                state.Filter!.Text( buffer.AsSpan( 0, count ) );
        }

        foreach ( var (_, canonicalizer) in _forms )
            canonicalizer.Text( buffer.AsSpan( 0, count ) );
    }


    /// <inheritdoc />
    protected override void Signature( IDictionary<string, string> namespaces )
    {
        var container = new XmlDocument() { PreserveWhitespace = true };

        using ( var writer = container.CreateNavigator()!.AppendChild() )
        {
            _context.WriteStart( writer, namespaces );
            writer.WriteEndElement();
        }

        this.Container = container;
    }


    /// <inheritdoc />
    protected override void ProcessingInstruction( string target, string data )
    {
        foreach ( var (_, canonicalizer) in _forms )
            canonicalizer.ProcessingInstruction( target, data );
    }


    /// <inheritdoc />
    protected override bool MustFlush
    {
        get
        {
            foreach ( var (_, canonicalizer) in _forms )
            {
                if ( canonicalizer.Written.Length >= FlushSize )
                    return true;
            }

            return _pending.Length >= FlushSize && IsUndecided() == false;
        }
    }


    /// <inheritdoc />
    protected override async ValueTask FlushAsync( CancellationToken cancellationToken )
    {
        Drain();

        if ( _content == null )
            return;

        // May have to be taken out yet
        if ( IsUndecided() == true )
        {
            if ( _pending.Length > MaxPending )
                throw new CryptographicException( $"The document has an element with more than {MaxPending} bytes which the signature could leave out." );

            return;
        }

        if ( _pending.Length > 0 )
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
        for ( var i = 0; i < _forms.Count; i++ )
        {
            var (isInclusive, canonicalizer) = _forms[ i ];
            var written = canonicalizer.Written.Span;

            if ( written.Length == 0 )
                continue;

            foreach ( var state in _digests )
            {
                if ( state.Digest.IsInclusive == isInclusive && IsOpen( state.Digest.Signature ) == false && state.Filter?.IsExcluding != true )
                    state.Hash.AppendData( written );
            }

            if ( _content != null && i == 0 && _open.Count == 0 && _filtered.Exists( x => x.Filter!.IsExcluding ) == false )
                _pending.Write( written );

            canonicalizer.Clear();
        }
    }


    /// <summary />
    private bool IsUndecided()
    {
        foreach ( var state in _filtered )
        {
            if ( state.Filter!.IsUndecided == true )
                return true;
        }

        return false;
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
        foreach ( var state in _digests )
        {
            state.Filter?.Dispose();
            state.Hash.Dispose();
        }
    }
}
