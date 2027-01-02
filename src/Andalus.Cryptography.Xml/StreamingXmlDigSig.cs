using Andalus.Cryptography.Xml.Internals;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
/// For enveloped and detached signatures, without transforms other than
/// canonicalization, such as the XPath ones in UBL signatures. Use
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
    /// Signs a document, and writes it with the signature as the first child of its
    /// document element.
    /// </summary>
    /// <remarks>
    /// The document is written in UTF-8. Its content does not change, but how it is
    /// written can, such as the quotes of attributes. When this fails, part of it may
    /// already have been written.
    /// </remarks>
    /// <param name="input">Document to sign. Must be seekable, since it is read twice.</param>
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
        var signature = await CreateSignatureAsync( input, provider, key, hashAlgorithm, options, enveloped: true, cancellationToken ).ConfigureAwait( false );

        input.Position = start;
        using var placer = new SignaturePlacer( output, signature );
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

        var signature = await CreateSignatureAsync( input, provider, key, hashAlgorithm, options, enveloped: false, cancellationToken ).ConfigureAwait( false );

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
    /// signatures, and in canonical form: in UTF-8, and without comments. It must be
    /// discarded if the result is not valid, or an exception is thrown.
    /// </param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="ArgumentException">The input is not seekable.</exception>
    /// <exception cref="XmlException">The document is not well-formed, or has a DTD.</exception>
    public static async Task<StreamingVerifyResult> VerifyAsync(
        Stream input,
        X509Certificate2 certificate,
        Stream? signedContent = null,
        CancellationToken cancellationToken = default )
    {
        ArgumentNullException.ThrowIfNull( input );
        ArgumentNullException.ThrowIfNull( certificate );
        CheckSeekable( input );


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
            return new StreamingVerifyResult() { HasSignatures = true, IsValid = false, Signatures = [], Error = ex.Message };
        }

        var checkers = collector.Signatures
            .Select( ( x, i ) => StreamingSignatureChecker.Check( x, certificate, i ) )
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
            await digests.ReadAsync( input, cancellationToken ).ConfigureAwait( false );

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
    /// is only known once all of it is read. Comments are not signed.
    /// </remarks>
    /// <param name="input">Document which was signed, which is read once.</param>
    /// <param name="signature">Document whose document element is the signature.</param>
    /// <param name="certificate">Trusted certificate, which the signature must be from.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="XmlException">Either document is not well-formed, or has a DTD.</exception>
    public static async Task<StreamingVerifyResult> VerifyDetachedAsync(
        Stream input,
        Stream signature,
        X509Certificate2 certificate,
        CancellationToken cancellationToken = default )
    {
        ArgumentNullException.ThrowIfNull( input );
        ArgumentNullException.ThrowIfNull( signature );
        ArgumentNullException.ThrowIfNull( certificate );

        var collector = new SignatureCollector();

        try
        {
            await collector.ReadAsync( signature, cancellationToken ).ConfigureAwait( false );
        }
        catch ( CryptographicException ex )
        {
            return new StreamingVerifyResult() { HasSignatures = true, IsValid = false, Signatures = [], Error = ex.Message };
        }

        if ( collector.IsSignatureDocument == false )
            return ToResult( [] );

        var checker = StreamingSignatureChecker.Check( collector.Signatures[ 0 ], certificate, index: null );
        using var digests = new DigestConsumer();

        foreach ( var digest in checker.Digests )
            digests.Add( digest );

        if ( checker.IsValid == true )
            await digests.ReadAsync( input, cancellationToken ).ConfigureAwait( false );

        return ToResult( [ checker.Complete( digests ) ] );
    }


    /// <summary>
    /// The signature, as XML. <see cref="XmlDigSig" /> makes it, over an empty document:
    /// only the digest of the document is computed here.
    /// </summary>
    private static async Task<string> CreateSignatureAsync(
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
        signedXml.AddReference( XmlDigSig.CreateReference( "", signatureOptions, enveloped ) );

        if ( isXades == true )
            XmlDigSig.AddXadesReference( signedXml, hashAlgorithm, signatureOptions );


        /*
         * 
         */
        using var digests = new DigestConsumer() { ReservedId = isXades == true ? options.PropertiesId : null };
        var digest = new DocumentDigest( hashAlgorithm, options.Canonicalization
            is not ( XmlCanonicalization.XmlDsigExcC14NTransform or XmlCanonicalization.XmlDsigExcC14NWithCommentsTransform ) );
        digests.Add( digest );
        await digests.ReadAsync( input, cancellationToken ).ConfigureAwait( false );

        var container = enveloped == true ? digests.Container! : new XmlDocument() { PreserveWhitespace = true };
        var signature = await XmlDigSig.ComputeSignatureAsync(
            signedXml, provider, key, hashAlgorithm, signatureOptions, cancellationToken, (digests.Get( digest ), container) ).ConfigureAwait( false );

        return signature.OuterXml;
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
