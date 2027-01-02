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
internal readonly record struct DocumentDigest( HashAlgorithmName Algorithm, bool IsInclusive, int? Signature = null );


/// <summary>
/// Digests the canonical form of a document: as a whole, or as signed by each of the
/// enveloped signatures in it, which leaves out that signature.
/// </summary>
internal sealed class DigestConsumer : XmlStreamConsumer, IDisposable
{
    private const int FlushSize = 32 * 1024;

    /// <summary>
    /// The canonical forms which the digests need: at most two.
    /// </summary>
    private readonly List<(bool IsInclusive, StreamingCanonicalizer Canonicalizer)> _forms = new();
    private readonly Dictionary<DocumentDigest, IncrementalHash> _digests = new();

    /// <summary>
    /// Signatures which are open, from the outermost: index, and depth.
    /// </summary>
    private readonly List<(int Index, int Depth)> _open = new();
    private int _signatures;

    private readonly Stream? _content;
    private readonly MemoryStream _pending = new();


    /// <summary />
    /// <param name="content">
    /// Receives the canonical form of the document without any signature, when given:
    /// that of the first digest.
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
    /// Document with only the document element, and what a signature within it takes
    /// from it, once the document is read.
    /// </summary>
    public XmlDocument? Container { get; private set; }


    /// <summary>
    /// Adds a digest to compute.
    /// </summary>
    public void Add( DocumentDigest digest )
    {
        if ( _digests.ContainsKey( digest ) == false )
            _digests.Add( digest, IncrementalHash.CreateHash( digest.Algorithm ) );

        if ( _forms.Any( x => x.IsInclusive == digest.IsInclusive ) == false )
            _forms.Add( (digest.IsInclusive, new StreamingCanonicalizer( digest.IsInclusive )) );
    }


    /// <summary>
    /// Digest which was added, once the document is read.
    /// </summary>
    public byte[] Get( DocumentDigest digest ) => _digests[ digest ].GetCurrentHash();


    /// <inheritdoc />
    protected override void StartElement( XmlReader reader, int depth )
    {
        if ( this.ReservedId != null )
            CheckIds( reader );

        if ( depth == 0 )
            this.Container = CreateContainer( reader );

        if ( IsSignature( reader ) == true )
        {
            Drain();
            _open.Add( (_signatures++, depth) );
        }

        foreach ( var (_, canonicalizer) in _forms )
            canonicalizer.StartElement( reader );
    }


    /// <inheritdoc />
    protected override void EndElement( int depth, bool isEmpty )
    {
        foreach ( var (_, canonicalizer) in _forms )
            canonicalizer.EndElement();

        if ( _open.Count > 0 && _open[ ^1 ].Depth == depth )
        {
            Drain();
            _open.RemoveAt( _open.Count - 1 );
        }
    }


    /// <inheritdoc />
    protected override void Text( char[] buffer, int count )
    {
        foreach ( var (_, canonicalizer) in _forms )
            canonicalizer.Text( buffer.AsSpan( 0, count ) );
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

            return _pending.Length >= FlushSize;
        }
    }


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
        for ( var i = 0; i < _forms.Count; i++ )
        {
            var (isInclusive, canonicalizer) = _forms[ i ];
            var written = canonicalizer.Written.Span;

            if ( written.Length == 0 )
                continue;

            foreach ( var (digest, hash) in _digests )
            {
                if ( digest.IsInclusive == isInclusive && IsOpen( digest.Signature ) == false )
                    hash.AppendData( written );
            }

            if ( _content != null && i == 0 && _open.Count == 0 )
                _pending.Write( written );

            canonicalizer.Clear();
        }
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
    private static XmlDocument CreateContainer( XmlReader reader )
    {
        var context = new SignatureContext();
        context.StartElement( reader, 0 );

        var container = new XmlDocument() { PreserveWhitespace = true };

        using ( var writer = container.CreateNavigator()!.AppendChild() )
        {
            context.WriteStart( writer, ( (IXmlNamespaceResolver) reader ).GetNamespacesInScope( XmlNamespaceScope.ExcludeXml ) );
            writer.WriteEndElement();
        }

        return container;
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
        foreach ( var hash in _digests.Values )
            hash.Dispose();
    }
}
