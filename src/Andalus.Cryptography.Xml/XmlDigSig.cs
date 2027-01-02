using Andalus.Cryptography.Xml.Algorithms;
using Andalus.Cryptography.Xml.Internals;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using System.Xml.XPath;

namespace Andalus.Cryptography.Xml;

/// <summary />
public class XmlDigSig
{
    /// <summary />
    static XmlDigSig()
    {
        CryptoConfigConfiguration.Register();
    }


    /// <summary />
    public static bool IsSigned( XmlDocument document )
    {
        return document.SelectSingleNode( " //ds:Signature ", XmlNs.CreateManager() ) != null;
    }


    /// <summary>
    /// Verifies every <c>ds:Signature</c> in a document signed with enveloped
    /// signatures: each must be valid, and must sign the whole document
    /// (a reference with <c>URI=""</c>).
    /// </summary>
    /// <param name="document">Signed document.</param>
    /// <param name="certificate">
    /// Trusted certificate which must have made every signature. When <c>null</c>,
    /// each signature is checked against the key in its own <c>ds:KeyInfo</c>.
    /// </param>
    /// <param name="allowedXPaths">
    /// XPath transforms which signatures may have: none, when <c>null</c>. They are
    /// compared by namespace, whatever prefixes they use.
    /// </param>
    /// <remarks>
    /// <para>
    /// Without <paramref name="certificate" />, a valid result proves only that the
    /// document was not changed since it was signed, not who signed it: anyone
    /// can sign a document with their own key and embed their own certificate.
    /// Check <see cref="VerifySignatureResult.Certificate" /> against a trusted
    /// certificate, or pass one.
    /// </para>
    /// <para>
    /// A signature which signs only some other content, such as an enveloping
    /// signature copied into the document, is not valid: use
    /// <see cref="VerifyEnveloping" /> for enveloping signatures.
    /// </para>
    /// <para>
    /// Read the signed content from <see cref="VerifySignatureResult.SignedDocument" />,
    /// not from <paramref name="document" />: anyone can add elements inside a
    /// <c>ds:Signature</c>, such as in <c>ds:Object</c> or <c>ds:KeyInfo</c>, and
    /// the signature stays valid.
    /// </para>
    /// <para>
    /// An XPath transform leaves content out of the signature, which anyone can then
    /// change. A signature with one which is not in <paramref name="allowedXPaths" />
    /// is not valid, and <see cref="VerifySignatureResult.Error" /> says which.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException">
    /// An allowed XPath is not valid, or has a prefix without a namespace.
    /// </exception>
    public static VerifyResult Verify( XmlDocument document, X509Certificate2? certificate = null, IEnumerable<XPathExclusion>? allowedXPaths = null )
    {
        Check( nameof( document ), document );
        var allowed = new XPathAllowList( allowedXPaths );

        var sigs = new List<VerifySignatureResult>();

        foreach ( XmlElement signatureElement in document.SelectNodes( " //ds:Signature ", XmlNs.CreateManager() )! )
            sigs.Add( VerifySignature( document, signatureElement, certificate, allowed, enveloping: false ) );

        return new VerifyResult()
        {
            IsValid = sigs.Count > 0 && sigs.All( x => x.IsValid == true ),
            HasSignatures = sigs.Count > 0,
            Signatures = sigs,
        };
    }


    /// <summary>
    /// Verifies all <c>&lt;Signature&gt;</c> elements in the document, each
    /// against the key in its own <c>ds:KeyInfo</c>. Returns <c>true</c> if all
    /// signatures are valid.
    /// </summary>
    /// <remarks>
    /// This proves only that the document was not changed since it was signed,
    /// not who signed it: see <see cref="Verify" />.
    /// </remarks>
    public static bool VerifyAll( XmlDocument document, IEnumerable<XPathExclusion>? allowedXPaths = null )
    {
        return Verify( document, null, allowedXPaths ).IsValid;
    }


    /// <summary>
    /// Verifies all signatures against an explicit certificate.
    /// </summary>
    /// <remarks>
    /// See <see cref="Verify" />.
    /// </remarks>
    public static bool VerifyAll( XmlDocument document, X509Certificate2 certificate, IEnumerable<XPathExclusion>? allowedXPaths = null )
    {
        return Verify( document, certificate, allowedXPaths ).IsValid;
    }


    /// <summary>
    /// Verifies an enveloping signature: the document element is a
    /// <c>ds:Signature</c> which signs one of its own <c>ds:Object</c> elements.
    /// </summary>
    /// <param name="document">Signed document.</param>
    /// <param name="certificate">
    /// Trusted certificate which must have made the signature. When <c>null</c>,
    /// the key in the signature's <c>ds:KeyInfo</c> is used: see <see cref="Verify" />.
    /// </param>
    /// <param name="allowedXPaths">
    /// XPath transforms which signatures may have, whatever prefixes they use. A
    /// signature with any other is not valid: see <see cref="Verify" />.
    /// </param>
    /// <remarks>
    /// Read the signed content from <see cref="VerifySignatureResult.SignedObject" />
    /// only, and not from <paramref name="document" />: other elements in it,
    /// including other <c>ds:Object</c> elements, are not signed.
    /// </remarks>
    public static VerifyResult VerifyEnveloping( XmlDocument document, X509Certificate2? certificate = null, IEnumerable<XPathExclusion>? allowedXPaths = null )
    {
        Check( nameof( document ), document );
        var allowed = new XPathAllowList( allowedXPaths );

        var root = document.DocumentElement;

        if ( root == null || root.LocalName != "Signature" || root.NamespaceURI != XmlNs.DigSig )
        {
            return new VerifyResult()
            {
                IsValid = false,
                HasSignatures = IsSigned( document ),
                Signatures = [],
            };
        }

        var sig = VerifySignature( document, root, certificate, allowed, enveloping: true );

        return new VerifyResult()
        {
            IsValid = sig.IsValid,
            HasSignatures = true,
            Signatures = [ sig ],
        };
    }


    /// <summary>
    /// Verifies a detached signature of <paramref name="document" />: it must sign
    /// the whole document (a reference with <c>URI=""</c>).
    /// </summary>
    /// <param name="document">Document which was signed.</param>
    /// <param name="detached">Signature: its document element is a <c>ds:Signature</c>.</param>
    /// <param name="certificate">
    /// Trusted certificate which must have made the signature. When <c>null</c>,
    /// the key in the signature's <c>ds:KeyInfo</c> is used: see <see cref="Verify" />.
    /// </param>
    /// <param name="allowedXPaths">
    /// XPath transforms which signatures may have, whatever prefixes they use. A
    /// signature with any other is not valid: see <see cref="Verify" />.
    /// </param>
    /// <remarks>
    /// Read the signed content from <see cref="VerifySignatureResult.SignedDocument" />,
    /// not from <paramref name="document" />: it can have content which the
    /// signature's transforms leave out, and comments which split its text.
    /// </remarks>
    public static VerifyResult VerifyDetached( XmlDocument document, XmlDocument detached, X509Certificate2? certificate = null, IEnumerable<XPathExclusion>? allowedXPaths = null )
    {
        Check( nameof( document ), document );
        Check( nameof( detached ), detached );
        var allowed = new XPathAllowList( allowedXPaths );

        var root = detached.DocumentElement;

        if ( root == null || root.LocalName != "Signature" || root.NamespaceURI != XmlNs.DigSig )
        {
            return new VerifyResult()
            {
                IsValid = false,
                HasSignatures = IsSigned( detached ),
                Signatures = [],
            };
        }

        var sig = VerifySignature( document, root, certificate, allowed, enveloping: false );

        return new VerifyResult()
        {
            IsValid = sig.IsValid,
            HasSignatures = true,
            Signatures = [ sig ],
        };
    }


    /// <summary>
    /// Checks one signature: its value, its references' digests, and that it
    /// signs what the caller will read.
    /// </summary>
    /// <param name="document">Document which references without a fragment resolve to.</param>
    /// <param name="signatureElement">Signature.</param>
    /// <param name="certificate">Trusted certificate, or <c>null</c> to use the signature's key info.</param>
    /// <param name="allowed">XPath transforms which the signature may have.</param>
    /// <param name="enveloping">
    /// Whether the signature must sign one of its own <c>ds:Object</c> elements;
    /// otherwise, it must sign the whole document.
    /// </param>
    private static VerifySignatureResult VerifySignature(
        XmlDocument document,
        XmlElement signatureElement,
        X509Certificate2? certificate,
        XPathAllowList allowed,
        bool enveloping )
    {
        try
        {
            return VerifySignatureCore( document, signatureElement, certificate, allowed, enveloping );
        }
        catch ( Exception ex ) when ( IsMalformedSignature( ex ) == true )
        {
            // Untrusted input: a signature which cannot be checked is not valid
            return new VerifySignatureResult()
            {
                Id = signatureElement.GetAttribute( "Id" ),
                IsValid = false,
                SignatureElement = signatureElement,
                Error = ex.Message,
            };
        }
    }


    /// <summary>
    /// Exceptions which <see cref="SignedXml" /> throws on a malformed signature:
    /// a missing or misplaced element, invalid base64, an unknown algorithm or
    /// transform, an ambiguous reference, a malformed certificate or XPath.
    /// </summary>
    internal static bool IsMalformedSignature( Exception ex )
    {
        return ex is CryptographicException
            or FormatException
            or ArgumentException
            or XmlException
            or XPathException;
    }


    /// <summary />
    private static VerifySignatureResult VerifySignatureCore(
        XmlDocument document,
        XmlElement signatureElement,
        X509Certificate2? certificate,
        XPathAllowList allowed,
        bool enveloping )
    {
        /*
         * A document type can give elements default attributes. They read as any
         * other, but are left out of what is digested, so nobody signs them.
         */
        if ( document.DocumentType != null || signatureElement.OwnerDocument.DocumentType != null )
        {
            return new VerifySignatureResult()
            {
                Id = signatureElement.GetAttribute( "Id" ),
                IsValid = false,
                SignatureElement = signatureElement,
                Error = "The document has a document type declaration (DTD), which is not allowed.",
            };
        }

        var signedXml = new AndalusSignedXml( document ) { SignatureFormatValidator = ReferenceChecker.IsValidFormat };
        signedXml.LoadXml( signatureElement );

        // SignedXml checks this too, but would not say why the signature is not valid
        if ( ReferenceChecker.IsValidFormat( signedXml ) == false )
            throw new CryptographicException( $"The canonicalization method '{signedXml.SignedInfo!.CanonicalizationMethod}' is not allowed, or the signature value is truncated." );

        ReferenceChecker.LoadNamespaces( signedXml, signatureElement );


        /*
         * Checked before anything else, so that an XPath which is not allowed is
         * never evaluated.
         */
        if ( allowed.Check( signedXml ) is { } notAllowed )
        {
            return new VerifySignatureResult()
            {
                Id = signatureElement.GetAttribute( "Id" ),
                IsValid = false,
                SignatureElement = signatureElement,
                Error = notAllowed,
            };
        }


        /*
         * Keeps what the signature signs, for the caller to read: the document
         * also has content which it does not sign, such as its own ds:Object and
         * ds:KeyInfo elements.
         */
        var contentReference = enveloping == true
            ? FindObjectReference( signedXml, signatureElement )
            : FindDocumentReference( signedXml );

        var capture = new CaptureTransform();
        contentReference?.TransformChain.Add( capture );


        /*
         * When the caller supplies a trusted certificate, the signature must
         * verify against it: any certificate embedded in the document is
         * attacker-controlled and must not be used instead.
         */
        var references = ReferenceChecker.Detach( signedXml );
        bool isValid;
        X509Certificate2? signer;

        if ( certificate != null )
        {
            isValid = signedXml.CheckSignature( certificate, true );
            signer = certificate;
        }
        else
        {
            isValid = signedXml.CheckSignatureReturningKey( out var signingKey );

            using ( signingKey )
                signer = signingKey != null ? FindCertificate( signedXml, signingKey ) : null;
        }

        isValid = references.RestoreAndCheck( document, signatureElement, isValid );


        /*
         * A valid signature proves that what it references was not changed: it
         * says nothing of the rest of the document. Without this check, a valid
         * signature of other content (such as an enveloping signature copied into
         * the document) would vouch for a document it never signed.
         */
        isValid = isValid && contentReference != null;


        /*
         * XAdES: the signed properties must identify the certificate which
         * verified the signature.
         */
        string? error = null;

        if ( isValid == true )
        {
            error = XadesVerifier.Check( signedXml, document, signatureElement, signer );
            isValid = error == null;
        }

        var content = isValid == true ? capture.ToDocument() : null;

        return new VerifySignatureResult()
        {
            Id = signatureElement.GetAttribute( "Id" ),
            IsValid = isValid,
            SignatureElement = signatureElement,
            Certificate = isValid == true ? signer : null,
            SignedObject = enveloping == true ? content?.DocumentElement : null,
            SignedDocument = enveloping == false ? content : null,
            Error = error,
        };
    }


    /// <summary>
    /// The reference which signs the whole document, if any: <c>URI=""</c>, or
    /// its equivalent <c>URI="#xpointer(/)"</c>.
    /// </summary>
    private static Reference? FindDocumentReference( SignedXml signedXml )
    {
        foreach ( Reference reference in signedXml.SignedInfo!.References )
        {
            if ( reference.Uri == "" || reference.Uri == "#xpointer(/)" )
                return reference;
        }

        return null;
    }


    /// <summary>
    /// The reference which signs a <c>ds:Object</c> child of the signature, if any.
    /// </summary>
    /// <remarks>
    /// Reference ids resolve to a single element in the document: an id used by
    /// more than one element fails verification. So the object found here is the
    /// one whose digest was checked.
    /// </remarks>
    private static Reference? FindObjectReference( SignedXml signedXml, XmlElement signatureElement )
    {
        foreach ( Reference reference in signedXml.SignedInfo!.References )
        {
            if ( reference.Uri is not { Length: > 1 } uri || uri[ 0 ] != '#' || uri.StartsWith( "#xpointer(", StringComparison.Ordinal ) == true )
                continue;

            var id = uri[ 1.. ];

            foreach ( XmlNode child in signatureElement.ChildNodes )
            {
                if ( child is XmlElement obj && obj.LocalName == "Object" && obj.NamespaceURI == XmlNs.DigSig && obj.GetAttribute( "Id" ) == id )
                    return reference;
            }
        }

        return null;
    }


    /// <summary>
    /// The certificate in the signature's key info which holds <paramref name="signingKey" />.
    /// </summary>
    private static X509Certificate2? FindCertificate( SignedXml signedXml, AsymmetricAlgorithm signingKey )
    {
        var spki = signingKey.ExportSubjectPublicKeyInfo();

        foreach ( var clause in signedXml.KeyInfo )
        {
            if ( clause is not KeyInfoX509Data x509Data || x509Data.Certificates == null )
                continue;

            foreach ( var cert in x509Data.Certificates )
            {
                if ( cert is X509Certificate2 cert2 && cert2.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual( spki ) == true )
                    return cert2;
            }
        }

        return null;
    }


    /// <summary>
    /// Signs a document, with a signature of the given type.
    /// </summary>
    /// <param name="signatureType">Signature type.</param>
    /// <param name="document">Document to sign.</param>
    /// <param name="provider">Provider which holds the key.</param>
    /// <param name="key">Signing key.</param>
    /// <param name="hashAlgorithm">Hash algorithm.</param>
    /// <param name="options">Options.</param>
    /// <param name="cancellationToken">Cancels the provider's signing call.</param>
    public static Task<XmlDocument> SignAsync(
        SignatureType signatureType,
        XmlDocument document,
        ICryptoProvider provider,
        KeyReference key,
        HashAlgorithmName hashAlgorithm,
        XmlDigSigOptions? options = null,
        CancellationToken cancellationToken = default
    )
    {
        return signatureType switch
        {
            SignatureType.Enveloped => SignEnvelopedAsync( document, provider, key, hashAlgorithm, options, cancellationToken ),
            SignatureType.Enveloping => SignEnvelopingAsync( document, provider, key, hashAlgorithm, options, cancellationToken ),
            SignatureType.Detached => SignDetachedAsync( document, provider, key, hashAlgorithm, options, cancellationToken ),
            _ => throw new ArgumentOutOfRangeException( nameof( signatureType ) ),
        };
    }


    /// <summary />
    public static async Task<XmlDocument> SignEnvelopedAsync(
        XmlDocument document,
        ICryptoProvider provider,
        KeyReference key,
        HashAlgorithmName hashAlgorithm,
        XmlDigSigOptions? options = null,
        CancellationToken cancellationToken = default )
    {
        Check( nameof( document ), document );
        options ??= new XmlDigSigOptions();
        EnsurePropertiesIdIsFree( document, options );
        cancellationToken.ThrowIfCancellationRequested();


        /*
         * 
         */
        var enveloped = options.EnvelopedSignaturePlacement ?? new Placements.FirstChildPlacement();
        enveloped.PreSignature( document );


        /*
         * 
         */
        var signedXml = new AndalusSignedXml( document );


        /*
         * 
         */
        var docRef = CreateReference( "", options, enveloped: true );
        signedXml.AddReference( docRef );

        if ( options.Profile is SignatureProfile.XadesTs101_903 or SignatureProfile.XadesEn319_132 )
            AddXadesReference( signedXml, hashAlgorithm, options );


        /*
         *
         */
        var xmlSig = await ComputeSignatureAsync( signedXml, provider, key, hashAlgorithm, options, cancellationToken ).ConfigureAwait( false );
        var docSig = (XmlElement) document.ImportNode( xmlSig, true );

        enveloped.PlaceSignature( document, docSig );

        return document;
    }


    /// <summary />
    public static async Task<XmlDocument> SignEnvelopingAsync(
        XmlDocument document,
        ICryptoProvider provider,
        KeyReference key,
        HashAlgorithmName hashAlgorithm,
        XmlDigSigOptions? options = null,
        CancellationToken cancellationToken = default )
    {
        Check( nameof( document ), document );
        options ??= new XmlDigSigOptions();
        EnsurePropertiesIdIsFree( document, options );
        cancellationToken.ThrowIfCancellationRequested();


        /*
         * 
         */
        var signedXml = new AndalusSignedXml();

        string objectId = "signed-" + Guid.NewGuid().ToString();

        // A copy: the caller may change the document while the provider signs
        var content = new XmlDocument { PreserveWhitespace = true };
        var dataObject = new DataObject( objectId, "", "", (XmlElement) content.ImportNode( document.DocumentElement!, true ) );
        signedXml.AddObject( dataObject );


        /*
         * 
         */
        var objRef = CreateReference( $"#{objectId}", options );
        signedXml.AddReference( objRef );

        if ( options.Profile is SignatureProfile.XadesTs101_903 or SignatureProfile.XadesEn319_132 )
            AddXadesReference( signedXml, hashAlgorithm, options );


        /*
         *
         */
        var xmlSig = await ComputeSignatureAsync( signedXml, provider, key, hashAlgorithm, options, cancellationToken ).ConfigureAwait( false );

        // Not copied, since it holds the whole content: without a document to
        // sign, SignedXml creates the signature in a new one
        var doc = xmlSig.OwnerDocument;
        doc.PreserveWhitespace = true;
        doc.AppendChild( xmlSig );

        return doc;
    }


    /// <summary />
    public static async Task<XmlDocument> SignDetachedAsync(
        XmlDocument document,
        ICryptoProvider provider,
        KeyReference key,
        HashAlgorithmName hashAlgorithm,
        XmlDigSigOptions? options = null,
        CancellationToken cancellationToken = default )
    {
        Check( nameof( document ), document );
        options ??= new XmlDigSigOptions();
        EnsurePropertiesIdIsFree( document, options );
        cancellationToken.ThrowIfCancellationRequested();


        /*
         * 
         */
        var signedXml = new AndalusSignedXml( document );


        /*
         * 
         */
        var extRef = CreateReference( "", options );
        signedXml.AddReference( extRef );

        if ( options.Profile is SignatureProfile.XadesTs101_903 or SignatureProfile.XadesEn319_132 )
            AddXadesReference( signedXml, hashAlgorithm, options );


        /*
         *
         */
        var signature = await ComputeSignatureAsync( signedXml, provider, key, hashAlgorithm, options, cancellationToken ).ConfigureAwait( false );

        var doc = new XmlDocument() { PreserveWhitespace = true };
        var root = doc.ImportNode( signature, true );
        doc.AppendChild( root );

        return doc;
    }


    /// <summary />
    internal static Reference CreateReference( string uri, XmlDigSigOptions options, bool enveloped = false )
    {
        var reference = new Reference( uri );


        /*
         *
         */
        if ( enveloped == true )
        {
            reference.AddTransform( new XmlDsigEnvelopedSignatureTransform() );

            var extra = options.EnvelopedSignaturePlacement?.GetTransforms();

            if ( extra != null )
            {
                foreach ( var transform in extra )
                    reference.AddTransform( CopyTransform( transform ) );
            }
        }


        /*
         *
         */
        if ( options.ReferenceTransforms != null )
        {
            foreach ( var transform in options.ReferenceTransforms )
                reference.AddTransform( CopyTransform( transform ) );
        }


        /*
         *
         */
        reference.AddTransform( CreateCanonicalizationTransform( options.Canonicalization ) );

        return reference;
    }


    /// <summary>
    /// A transform for a single signature: one holds the content which it is
    /// transforming, so the caller's cannot be used by several signatures at once.
    /// </summary>
    /// <remarks>
    /// Only the transforms of .NET and of this library can be copied: others may
    /// have a state which is not in their XML.
    /// </remarks>
    private static Transform CopyTransform( Transform transform )
    {
        var type = transform.GetType();

        if ( type == typeof( XmlDsigXPathTransform ) )
            return PruningXPathTransform.Replace( transform );

        if ( type.Assembly != typeof( Transform ).Assembly && type.Assembly != typeof( XmlDigSig ).Assembly )
            return transform;

        if ( type.GetConstructor( Type.EmptyTypes ) == null )
            return transform;

        var copy = (Transform) Activator.CreateInstance( type )!;
        copy.Algorithm = transform.Algorithm;
        copy.LoadInnerXml( transform.GetXml().ChildNodes );

        return copy;
    }


    /// <summary>
    /// Adds the XAdES qualifying properties, as a <c>ds:Object</c>, and a reference
    /// to their <c>xades:SignedProperties</c>.
    /// </summary>
    internal static void AddXadesReference( SignedXml signedXml, HashAlgorithmName hashAlgorithm, XmlDigSigOptions options )
    {
        if ( options.Certificate is null )
            throw new InvalidOperationException( options.Profile == SignatureProfile.XadesTs101_903
                ? "Certificate is required for XAdES TS 101 903 profile."
                : "Certificate is required for XAdES EN 319 132-1 profile." );

        var sigId = "sig-" + Guid.NewGuid().ToString();
        signedXml.Signature.Id = sigId;

        var tempDoc = new XmlDocument { PreserveWhitespace = true };
        var xadesElement = options.Profile == SignatureProfile.XadesTs101_903
            ? XadesTs101903.BuildXadesObject( tempDoc, options.Certificate, options.PropertiesId )
            : XadesEn319132.BuildXadesObject( tempDoc, options.Certificate, options.PropertiesId );

        xadesElement.SetAttribute( "Target", "#" + sigId );

        var signedPropsId = xadesElement
            .SelectSingleNode( "//x132:SignedProperties/@Id", XmlNs.CreateManager() )!.Value;

        var xadesObject = new DataObject( "xades-object-" + Guid.NewGuid(), "", "", xadesElement );
        signedXml.AddObject( xadesObject );

        var xadesRef = new Reference( "#" + signedPropsId )
        {
            Type = XadesVerifier.SignedPropertiesType,
            DigestMethod = ToDigestMethod( hashAlgorithm ),
        };

        // XAdES spec (ETSI EN 319 132) recommends exclusive C14N for xades:SignedProperties
        // to avoid inheriting ancestor namespace declarations that differ between signing
        // and verification contexts.
        xadesRef.AddTransform( CreateCanonicalizationTransform( options.XadesCanonicalization ?? XmlCanonicalization.XmlDsigExcC14NTransform ) );
        signedXml.AddReference( xadesRef );
    }


    /// <summary>
    /// A fixed <see cref="XmlDigSigOptions.PropertiesId" /> must not be in use in
    /// the document.
    /// </summary>
    /// <remarks>
    /// While signing, the reference to <c>xades:SignedProperties</c> resolves
    /// against the document first: it would digest the element already there,
    /// and the signed document would hold the id twice, which fails verification.
    /// This holds for every signature type: an enveloping signature copies the
    /// document into a <c>ds:Object</c>, which is searched before the properties.
    /// </remarks>
    /// <exception cref="ArgumentException">An element of the document has that id.</exception>
    private static void EnsurePropertiesIdIsFree( XmlDocument document, XmlDigSigOptions options )
    {
        if ( options.PropertiesId == null )
            return;

        if ( options.Profile is not ( SignatureProfile.XadesTs101_903 or SignatureProfile.XadesEn319_132 ) )
            return;

        var id = options.PropertiesId;

        foreach ( XmlElement element in document.GetElementsByTagName( "*" ) )
        {
            // Most elements have no attributes: skip them without reading any
            if ( element.HasAttributes == false )
                continue;

            // The attributes which SignedXml resolves #id references against
            foreach ( XmlAttribute attr in element.Attributes )
            {
                if ( attr.Name is "Id" or "id" or "ID" && attr.Value == id )
                    throw new ArgumentException( $"The document already has an element with id '{id}': each signature needs its own PropertiesId.", nameof( options ) );
            }
        }
    }


    /// <summary>
    /// Signs in two steps. <see cref="SignedXml.ComputeSignature()" /> digests
    /// the references and hashes <c>ds:SignedInfo</c>, with a key which only
    /// records that hash. Then the provider signs the hash, asynchronously, and
    /// its signature replaces the placeholder value.
    /// </summary>
    /// <remarks>
    /// <c>ComputeSignature</c> is synchronous: calling the provider from within
    /// it would mean blocking on an asynchronous call, which deadlocks under a
    /// single-threaded synchronization context (UI, legacy ASP.NET) and cannot
    /// be cancelled.
    /// </remarks>
    /// <param name="signedXml">Signature, with its references.</param>
    /// <param name="provider">Provider which holds the key.</param>
    /// <param name="key">Signing key.</param>
    /// <param name="hashAlgorithm">Hash algorithm.</param>
    /// <param name="options">Options.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <param name="precomputed">
    /// Digest of the first reference, when already known: it replaces the one which
    /// <see cref="SignedXml" /> computes. With it, a document whose document element
    /// has the namespaces and <c>xml</c> attributes around where the signature will
    /// be; or an empty one, when it will be by itself.
    /// </param>
    internal static async Task<XmlElement> ComputeSignatureAsync(
        SignedXml signedXml,
        ICryptoProvider provider,
        KeyReference key,
        HashAlgorithmName hashAlgorithm,
        XmlDigSigOptions options,
        CancellationToken cancellationToken,
        (byte[] Digest, XmlDocument Container)? precomputed = null )
    {
        var family = key.KeyType.Family();
        using var capture = CreateHashCapture( key );

        signedXml.SigningKey = capture;
        signedXml.SignedInfo!.CanonicalizationMethod = options.Canonicalization.ToAlgorithmUrl();
        signedXml.SignedInfo.SignatureMethod = ToSignatureMethod( key.KeyType.Family(), hashAlgorithm );

        // Set digest method on all references
        var digestMethod = ToDigestMethod( hashAlgorithm );

        foreach ( Reference reference in signedXml.SignedInfo.References )
            reference.DigestMethod = digestMethod;

        AddKeyInfo( signedXml, options );


        /*
         * The signature value is not part of SignedInfo: replacing it does not
         * change the hash which the provider signs.
         */
        signedXml.ComputeSignature();

        var hash = ( (IHashCapture) capture ).Hash
            ?? throw new InvalidOperationException( "SignedXml did not ask for a signature." );

        if ( precomputed is var (digest, container) )
        {
            ( (Reference) signedXml.SignedInfo.References[ 0 ]! ).DigestValue = digest;
            hash = HashSignedInfo( signedXml, container, hashAlgorithm );
        }

        var result = await provider.SignHashAsync( key, hash, hashAlgorithm, cancellationToken ).ConfigureAwait( false );

        // Provider returns DER for ECDSA; XML-DSig expects IEEE P1363
        signedXml.Signature.SignatureValue = family == KeyFamily.Ecdsa
            ? SignatureFormat.ConvertDerToIeeeP1363( result.Signature, key.KeyType.CurveOrder() )
            : result.Signature;

        return signedXml.GetXml();
    }


    /// <summary>
    /// Hash of <c>ds:SignedInfo</c>, with the signature where it will be: inclusive
    /// canonicalization depends on the elements around it, which <paramref name="container" />
    /// has.
    /// </summary>
    private static byte[] HashSignedInfo( SignedXml signedXml, XmlDocument container, HashAlgorithmName hashAlgorithm )
    {
        var signature = (XmlElement) container.ImportNode( signedXml.GetXml(), true );
        ( (XmlNode?) container.DocumentElement ?? container ).AppendChild( signature );

        var signedInfo = (XmlElement) signature.SelectSingleNode( "ds:SignedInfo", XmlNs.CreateManager() )!;

        return ElementDigest.Compute( signedInfo, signedXml.SignedInfo!.CanonicalizationMethod, hashAlgorithm );
    }


    /// <summary />
    private static Transform CreateCanonicalizationTransform( XmlCanonicalization canon )
    {
        return canon switch
        {
            XmlCanonicalization.XmlDsigC14NTransform => new XmlDsigC14NTransform(),
            XmlCanonicalization.XmlDsigC14NWithCommentsTransform => new XmlDsigC14NWithCommentsTransform(),

            XmlCanonicalization.XmlDsigC14N11Transform => new XmlDsigC14N11Transform(),
            XmlCanonicalization.XmlDsigC14N11WithCommentsTransform => new XmlDsigC14N11WithCommentsTransform(),

            XmlCanonicalization.XmlDsigExcC14NTransform => new XmlDsigExcC14NTransform(),
            XmlCanonicalization.XmlDsigExcC14NWithCommentsTransform => new XmlDsigExcC14NWithCommentsTransform(),

            _ => throw new NotSupportedException( $"Xml canonicalization '{canon}' is not supported" ),
        };
    }


    /// <summary>
    /// A key for <see cref="SignedXml" /> which records the hash to sign,
    /// instead of signing it.
    /// </summary>
    private static AsymmetricAlgorithm CreateHashCapture( KeyReference key )
    {
        return key.KeyType.Family() switch
        {
            KeyFamily.Ecdsa => new HashCapturingEcdsa( key ),
            KeyFamily.Rsa => new HashCapturingRsa( key ),

            _ => throw new NotSupportedException( $"Key type '{key.KeyType}' is not supported." )
        };
    }


    /// <summary />
    private static void AddKeyInfo( SignedXml signedXml, XmlDigSigOptions options )
    {
        if ( options.AddKeyInfo == KeyInfoPart.None )
            return;

        if ( options.Certificate is null )
            throw new InvalidOperationException( "Certificate is required when adding key info." );

        var x509Data = new KeyInfoX509Data();

        if ( options.AddKeyInfo.HasFlag( KeyInfoPart.Certificate ) )
            x509Data.AddCertificate( options.Certificate );

        if ( options.AddKeyInfo.HasFlag( KeyInfoPart.Issuer ) )
            x509Data.AddIssuerSerial( options.Certificate.Issuer, options.Certificate.SerialNumber );

        if ( options.AddKeyInfo.HasFlag( KeyInfoPart.SubjectName ) )
            x509Data.AddSubjectName( options.Certificate.Subject );

        var keyInfo = new KeyInfo();
        keyInfo.AddClause( x509Data );

        signedXml.KeyInfo = keyInfo;
    }


    /// <summary />
    internal static string ToDigestMethod( HashAlgorithmName hashAlgorithm )
    {
        return hashAlgorithm.Name switch
        {
            "SHA256" => SignedXml.XmlDsigSHA256Url,
            "SHA384" => SignedXml.XmlDsigSHA384Url,
            "SHA512" => SignedXml.XmlDsigSHA512Url,
            _ => throw new NotSupportedException( $"Hash algorithm '{hashAlgorithm.Name}' is not supported." ),
        };
    }


    /// <summary />
    private static string ToSignatureMethod( KeyFamily keyFamily, HashAlgorithmName hashAlgorithm )
    {
        if ( keyFamily == KeyFamily.Ecdsa )
        {
            return hashAlgorithm.Name switch
            {
                "SHA256" => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
                "SHA384" => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
                "SHA512" => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512",
                _ => throw new NotSupportedException( $"Hash algorithm '{hashAlgorithm.Name}' is not supported." ),
            };
        }
        else
        {
            return hashAlgorithm.Name switch
            {
                "SHA256" => SignedXml.XmlDsigRSASHA256Url,
                "SHA384" => SignedXml.XmlDsigRSASHA384Url,
                "SHA512" => SignedXml.XmlDsigRSASHA512Url,
                _ => throw new NotSupportedException( $"Hash algorithm '{hashAlgorithm.Name}' is not supported." ),
            };
        }
    }


    /// <summary />
    private static void Check( string paramName, XmlDocument document )
    {
        if ( document.PreserveWhitespace == false )
            throw new ArgumentException( "Expected XML document to be initialized with PreserveWhitespace = true", paramName );
    }
}
