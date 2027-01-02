using Andalus.Cryptography.Xml.Internals;
using Andalus.Cryptography.Xml.Placements;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Xml;

/// <summary>
/// Signs and verifies large documents, which are read as a stream: the memory used
/// does not depend on their size. Signatures are the same as those of
/// <see cref="XmlDigSig" />, and each can verify those of the other.
/// </summary>
/// <remarks>
/// <para>
/// For enveloped and detached signatures, with no transforms other than
/// canonicalization, and the XPath ones which leave out elements, as in UBL
/// signatures: see <see cref="StreamingXmlDigSigOptions.XPathExclusions" />. Use
/// <see cref="XmlDigSig" /> for any others.
/// </para>
/// <para>
/// Streams are read from where they are at, and are left open. Documents with a
/// document type declaration (DTD) are not allowed.
/// </para>
/// <para>
/// The only difference is in text with a carriage return written as a reference
/// (<c>&amp;#13;</c>): it is signed as the standard says, but <see cref="XmlDigSig" />
/// signs a line feed in its place, as .NET does. So neither can verify the
/// signature which the other makes of such a document.
/// </para>
/// </remarks>
public static class StreamingXmlDigSig
{
    /// <summary>
    /// Signs a document, and writes it with the signature: as the first child of its
    /// document element, unless <see cref="StreamingXmlDigSigOptions.EnvelopedSignaturePlacement" />
    /// puts it somewhere else.
    /// </summary>
    /// <remarks>
    /// The document is written in UTF-8. Its content does not change, but how it is
    /// written can, such as the quotes of attributes. When this fails, part of it may
    /// already have been written.
    /// </remarks>
    /// <param name="input">Document to sign. Must be seekable, since it is read more than once.</param>
    /// <param name="output">Where to write the signed document to. Not the same as <paramref name="input" />.</param>
    /// <param name="provider">Provider which holds the key.</param>
    /// <param name="key">Signing key.</param>
    /// <param name="hashAlgorithm">Hash algorithm.</param>
    /// <param name="options">Options.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="ArgumentException">
    /// The input is not seekable, or an element of it has the id in
    /// <see cref="StreamingXmlDigSigOptions.PropertiesId" />.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// An XPath transform cannot be evaluated while reading, or the placement does not
    /// only add to the document.
    /// </exception>
    /// <exception cref="XmlException">The document is not well-formed, or has a DTD.</exception>
    public static async Task SignEnvelopedAsync(
        Stream input,
        Stream output,
        ICryptoProvider provider,
        KeyReference key,
        HashAlgorithmName hashAlgorithm,
        StreamingXmlDigSigOptions? options = null,
        CancellationToken cancellationToken = default )
    {
        ArgumentNullException.ThrowIfNull( input );
        ArgumentNullException.ThrowIfNull( output );
        CheckSeekable( input );

        if ( ReferenceEquals( input, output ) == true )
            throw new ArgumentException( "The output must not be the input: it is written while the input is read.", nameof( output ) );

        var start = input.Position;
        var (signature, insertions) = await CreateSignatureAsync( input, provider, key, hashAlgorithm, options, enveloped: true, cancellationToken ).ConfigureAwait( false );

        input.Position = start;
        using var placer = new SignaturePlacer( output, signature ) { Insertions = insertions };
        await placer.ReadAsync( input, cancellationToken ).ConfigureAwait( false );
        await output.FlushAsync( cancellationToken ).ConfigureAwait( false );
    }


    /// <summary>
    /// Signs a document, and writes the signature by itself.
    /// </summary>
    /// <param name="input">Document to sign, which is read once.</param>
    /// <param name="output">Where to write the signature to, in UTF-8.</param>
    /// <param name="provider">Provider which holds the key.</param>
    /// <param name="key">Signing key.</param>
    /// <param name="hashAlgorithm">Hash algorithm.</param>
    /// <param name="options">Options.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="ArgumentException">
    /// An element of the document has the id in <see cref="StreamingXmlDigSigOptions.PropertiesId" />.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// An XPath transform cannot be evaluated while reading.
    /// </exception>
    /// <exception cref="XmlException">The document is not well-formed, or has a DTD.</exception>
    public static async Task SignDetachedAsync(
        Stream input,
        Stream output,
        ICryptoProvider provider,
        KeyReference key,
        HashAlgorithmName hashAlgorithm,
        StreamingXmlDigSigOptions? options = null,
        CancellationToken cancellationToken = default )
    {
        ArgumentNullException.ThrowIfNull( input );
        ArgumentNullException.ThrowIfNull( output );

        var (signature, _) = await CreateSignatureAsync( input, provider, key, hashAlgorithm, options, enveloped: false, cancellationToken ).ConfigureAwait( false );

        await output.WriteAsync( Encoding.UTF8.GetBytes( signature ), cancellationToken ).ConfigureAwait( false );
        await output.FlushAsync( cancellationToken ).ConfigureAwait( false );
    }


    /// <summary>
    /// Verifies that a document has enveloped signatures, and that each one is valid
    /// and signs the whole document.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Do not use anything from the document before this says that it is valid: that
    /// is only known once all of it is read.
    /// </para>
    /// <para>
    /// Even then, the document can have content which nobody signed, inside its
    /// <c>ds:Signature</c> elements: a search for an element could find one there.
    /// Use <paramref name="signedContent" />, which only has what was signed.
    /// </para>
    /// </remarks>
    /// <param name="input">Signed document. Must be seekable, since it is read twice.</param>
    /// <param name="certificate">Trusted certificate, which all signatures must be from.</param>
    /// <param name="signedContent">
    /// When given, the content which was signed is written here, without the
    /// signatures, nor what any of them leaves out, and in canonical form: in UTF-8, and
    /// without comments. It must be discarded if the result is not valid, or an
    /// exception is thrown.
    /// </param>
    /// <param name="allowedXPaths">
    /// XPath transforms which signatures can have: each leaves content out, which
    /// anyone can then change. A signature with any other one is not valid.
    /// </param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="ArgumentException">The input is not seekable.</exception>
    /// <exception cref="XmlException">The document is not well-formed, or has a DTD.</exception>
    public static async Task<StreamingVerifyResult> VerifyAsync(
        Stream input,
        X509Certificate2 certificate,
        Stream? signedContent = null,
        IEnumerable<XPathExclusion>? allowedXPaths = null,
        CancellationToken cancellationToken = default )
    {
        ArgumentNullException.ThrowIfNull( input );
        ArgumentNullException.ThrowIfNull( certificate );
        CheckSeekable( input );

        var allowed = new XPathAllowList( allowedXPaths );


        /*
         * The signatures first: only those which are otherwise valid are worth
         * digesting the document for.
         */
        var start = input.Position;
        var collector = new SignatureCollector();

        try
        {
            await collector.ReadAsync( input, cancellationToken ).ConfigureAwait( false );
        }
        catch ( CryptographicException ex )
        {
            return ToResult( ex );
        }

        var checkers = collector.Signatures
            .Select( ( x, i ) => StreamingSignatureChecker.Check( x, certificate, i, allowed ) )
            .ToList();


        /*
         * 
         */
        var canBeValid = checkers.Count > 0 && checkers.All( x => x.IsValid );
        using var digests = new DigestConsumer( canBeValid == true ? signedContent : null );

        foreach ( var digest in checkers.SelectMany( x => x.Digests ) )
            digests.Add( digest );

        if ( checkers.Any( x => x.IsValid ) == true )
        {
            input.Position = start;

            try
            {
                await digests.ReadAsync( input, cancellationToken ).ConfigureAwait( false );
            }
            catch ( CryptographicException ex )
            {
                return ToResult( ex );
            }

            if ( canBeValid == true && signedContent != null )
                await signedContent.FlushAsync( cancellationToken ).ConfigureAwait( false );
        }

        return ToResult( checkers.Select( x => x.Complete( digests ) ) );
    }


    /// <summary>
    /// Verifies that a detached signature is valid, and signs the whole document.
    /// </summary>
    /// <remarks>
    /// Do not use anything from the document before this says that it is valid: that
    /// is only known once all of it is read. Comments are not signed, nor is what the
    /// XPath transforms in <paramref name="allowedXPaths" /> leave out.
    /// </remarks>
    /// <param name="input">Document which was signed, which is read once.</param>
    /// <param name="signature">Document whose document element is the signature.</param>
    /// <param name="certificate">Trusted certificate, which the signature must be from.</param>
    /// <param name="allowedXPaths">
    /// XPath transforms which signatures can have: each leaves content out, which
    /// anyone can then change. A signature with any other one is not valid.
    /// </param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="XmlException">Either document is not well-formed, or has a DTD.</exception>
    public static async Task<StreamingVerifyResult> VerifyDetachedAsync(
        Stream input,
        Stream signature,
        X509Certificate2 certificate,
        IEnumerable<XPathExclusion>? allowedXPaths = null,
        CancellationToken cancellationToken = default )
    {
        ArgumentNullException.ThrowIfNull( input );
        ArgumentNullException.ThrowIfNull( signature );
        ArgumentNullException.ThrowIfNull( certificate );

        var allowed = new XPathAllowList( allowedXPaths );
        var collector = new SignatureCollector();

        try
        {
            await collector.ReadAsync( signature, cancellationToken ).ConfigureAwait( false );
        }
        catch ( CryptographicException ex )
        {
            return ToResult( ex );
        }

        if ( collector.IsSignatureDocument == false )
            return ToResult( [] );

        var checker = StreamingSignatureChecker.Check( collector.Signatures[ 0 ], certificate, index: null, allowed );
        using var digests = new DigestConsumer();

        foreach ( var digest in checker.Digests )
            digests.Add( digest );

        if ( checker.IsValid == true )
        {
            try
            {
                await digests.ReadAsync( input, cancellationToken ).ConfigureAwait( false );
            }
            catch ( CryptographicException ex )
            {
                return ToResult( ex );
            }
        }

        return ToResult( [ checker.Complete( digests ) ] );
    }


    /// <summary>
    /// The signature, as XML, and where it goes when enveloped. <see cref="XmlDigSig" />
    /// makes it, over an empty document: only the digest of the document is computed here.
    /// </summary>
    private static async Task<(string Signature, Insertions? Insertions)> CreateSignatureAsync(
        Stream input,
        ICryptoProvider provider,
        KeyReference key,
        HashAlgorithmName hashAlgorithm,
        StreamingXmlDigSigOptions? options,
        bool enveloped,
        CancellationToken cancellationToken )
    {
        ArgumentNullException.ThrowIfNull( provider );
        ArgumentNullException.ThrowIfNull( key );
        options ??= new StreamingXmlDigSigOptions();

        var isXades = options.Profile is SignatureProfile.XadesTs101_903 or SignatureProfile.XadesEn319_132;

        var signatureOptions = new XmlDigSigOptions()
        {
            Profile = options.Profile,
            PropertiesId = options.PropertiesId,
            Certificate = options.Certificate,
            AddKeyInfo = options.AddKeyInfo,
            Canonicalization = options.Canonicalization,
            EnvelopedSignaturePlacement = options.EnvelopedSignaturePlacement,
            ReferenceTransforms = options.XPathExclusions?.Select( x => (Transform) x.ToTransform() ).ToList(),
        };


        /*
         * Fails before the document is read, rather than after, when the options
         * are not valid.
         */
        _ = XmlDigSig.ToDigestMethod( hashAlgorithm );

        if ( options.AddKeyInfo != KeyInfoPart.None && options.Certificate == null )
            throw new InvalidOperationException( "Certificate is required when adding key info." );

        var empty = new XmlDocument() { PreserveWhitespace = true };
        empty.AppendChild( empty.CreateElement( "empty" ) );

        var signedXml = new AndalusSignedXml( empty );
        var reference = XmlDigSig.CreateReference( "", signatureOptions, enveloped );
        signedXml.AddReference( reference );

        var transforms = DocumentTransforms.Parse( reference, enveloped, out var unsupported )
            ?? throw new NotSupportedException( $"The signature would have {unsupported}, which is not supported when streaming: use XmlDigSig." );

        if ( isXades == true )
            XmlDigSig.AddXadesReference( signedXml, hashAlgorithm, signatureOptions );


        /*
         * 
         */
        var insertions = enveloped == true
            ? await PlaceAsync( input, options.EnvelopedSignaturePlacement, cancellationToken ).ConfigureAwait( false )
            : null;


        /*
         * 
         */
        using var digests = new DigestConsumer() { ReservedId = isXades == true ? options.PropertiesId : null, Insertions = insertions };
        var digest = new DocumentDigest( hashAlgorithm, transforms.IsInclusive, Exclusions: transforms.Exclusions );
        digests.Add( digest );
        await digests.ReadAsync( input, cancellationToken ).ConfigureAwait( false );

        var container = enveloped == true ? digests.Container! : new XmlDocument() { PreserveWhitespace = true };
        var signature = await XmlDigSig.ComputeSignatureAsync(
            signedXml, provider, key, hashAlgorithm, signatureOptions, cancellationToken, (digests.Get( digest ), container) ).ConfigureAwait( false );

        return (signature.OuterXml, insertions);
    }


    /// <summary>
    /// What the placement adds to the document, and where. Leaves the stream where it was.
    /// </summary>
    private static async Task<Insertions> PlaceAsync( Stream input, IEnvelopedSignaturePlacement? placement, CancellationToken cancellationToken )
    {
        // There is no need to read the document for these: others can derive from them
        if ( placement == null || placement.GetType() == typeof( FirstChildPlacement ) )
            return Insertions.First;

        if ( placement.GetType() == typeof( LastChildPlacement ) )
            return Insertions.Last;

        var start = input.Position;
        var insertions = await PlacementSkeleton.PlaceAsync( input, placement, cancellationToken ).ConfigureAwait( false );
        input.Position = start;

        return insertions;
    }


    /// <summary>
    /// For a document which has more than the limits allow.
    /// </summary>
    private static StreamingVerifyResult ToResult( CryptographicException exception )
    {
        return new StreamingVerifyResult() { HasSignatures = true, IsValid = false, Signatures = [], Error = exception.Message };
    }


    /// <summary />
    private static StreamingVerifyResult ToResult( IEnumerable<StreamingVerifySignatureResult> signatures )
    {
        var list = signatures.ToList();

        return new StreamingVerifyResult()
        {
            HasSignatures = list.Count > 0,
            IsValid = list.Count > 0 && list.All( x => x.IsValid ),
            Signatures = list,
        };
    }


    /// <summary />
    private static void CheckSeekable( Stream input )
    {
        if ( input.CanSeek == false )
            throw new ArgumentException( "The input must be seekable, since it is read twice: copy it to a file first.", nameof( input ) );
    }
}
