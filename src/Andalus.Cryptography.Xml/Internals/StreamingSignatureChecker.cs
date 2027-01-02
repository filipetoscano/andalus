using Andalus.Cryptography.Xml.Algorithms;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Checks a signature in two steps: everything but the digest of the document it
/// signs, and then that digest, once the document is read.
/// </summary>
internal sealed class StreamingSignatureChecker
{
    private readonly string _id;
    private readonly int? _index;
    private readonly List<(DocumentDigest Digest, byte[] Value)> _expected = new();
    private bool _isValid;
    private string? _error;


    /// <summary />
    private StreamingSignatureChecker( XmlElement signatureElement, int? index )
    {
        _index = index;
        _id = signatureElement.GetAttribute( "Id" );
    }


    /// <summary>
    /// Whether the signature can still be valid.
    /// </summary>
    public bool IsValid => _isValid;


    /// <summary>
    /// Digests of the document which the signature has: none when it is not valid.
    /// </summary>
    public IEnumerable<DocumentDigest> Digests => _isValid == true ? _expected.Select( x => x.Digest ) : [];


    /// <summary>
    /// Checks the signature value, the digests of what is within the signature, and
    /// its XAdES properties.
    /// </summary>
    /// <param name="signatureElement">Signature, within what it takes from the elements around it.</param>
    /// <param name="certificate">Trusted certificate.</param>
    /// <param name="index">
    /// Position of an enveloped signature among those in the document; <c>null</c> for
    /// a detached one.
    /// </param>
    /// <param name="allowed">XPath transforms which the signature can have.</param>
    public static StreamingSignatureChecker Check( XmlElement signatureElement, X509Certificate2 certificate, int? index, XPathAllowList allowed )
    {
        var checker = new StreamingSignatureChecker( signatureElement, index );

        try
        {
            checker._error = checker.CheckCore( signatureElement, certificate, allowed );
        }
        catch ( Exception ex ) when ( XmlDigSig.IsMalformedSignature( ex ) == true )
        {
            // Untrusted input: a signature which cannot be checked is not valid
            checker._isValid = false;
            checker._error = ex.Message;
        }

        return checker;
    }


    /// <summary>
    /// Checks the digests of the document.
    /// </summary>
    /// <param name="digests">Actual digests of the document.</param>
    public StreamingVerifySignatureResult Complete( DigestConsumer digests )
    {
        return new StreamingVerifySignatureResult()
        {
            Id = _id,
            IsValid = _isValid == true
                && _expected.Count > 0
                && _expected.All( x => digests.Get( x.Digest ).AsSpan().SequenceEqual( x.Value ) ),
            Error = _error,
        };
    }


    /// <summary>
    /// Sets <see cref="_isValid" />, and returns why it is not, when known.
    /// </summary>
    private string? CheckCore( XmlElement signatureElement, X509Certificate2 certificate, XPathAllowList allowed )
    {
        var document = signatureElement.OwnerDocument;
        var signedXml = new AndalusSignedXml( document ) { SignatureFormatValidator = ReferenceChecker.IsValidFormat };
        signedXml.LoadXml( signatureElement );

        var ns = XmlNs.CreateManager();
        var method = signatureElement.SelectSingleNode( "ds:SignedInfo/ds:CanonicalizationMethod", ns );

        // SignedXml checks this too, but would not say why the signature is not valid
        if ( ReferenceChecker.IsValidFormat( signedXml ) == false )
            return $"The canonicalization method '{signedXml.SignedInfo!.CanonicalizationMethod}' is not allowed, or the signature value is truncated.";

        if ( method!.ChildNodes.OfType<XmlElement>().Any() == true )
            return NotSupported( "a canonicalization method with parameters" );

        if ( allowed.Check( signedXml ) is { } notAllowed )
            return notAllowed;


        /*
         * Every reference must be known to be digested in the same way as here.
         */
        var references = signedXml.SignedInfo!.References.Cast<Reference>().ToArray();

        foreach ( var reference in references )
        {
            if ( reference.Uri == "" )
            {
                if ( DocumentTransforms.Parse( reference, isEnveloped: _index != null, out var unsupported ) is not { } transforms )
                    return NotSupported( unsupported );

                var digest = new DocumentDigest( ToHashAlgorithm( reference.DigestMethod ), transforms.IsInclusive, _index, transforms.Exclusions );
                _expected.Add( (digest, reference.DigestValue ?? []) );
                continue;
            }

            if ( reference.Uri is not { Length: > 1 } uri || uri[ 0 ] != '#' || uri.Contains( '(' ) == true )
                return NotSupported( $"a reference to '{reference.Uri}'" );

            if ( DocumentTransforms.ParseCanonicalization( reference ) == null )
                return NotSupported( $"the transforms of the reference to '{reference.Uri}'" );
        }

        if ( _expected.Count == 0 )
            return "The signature does not sign the document.";


        /*
         * The value first: only then does what the signature says matter.
         */
        var signedInfo = (XmlElement) signatureElement.SelectSingleNode( "ds:SignedInfo", ns )!;

        if ( VerifyValue( signedXml, signedInfo, certificate ) == false )
            return null;

        foreach ( var reference in references.Where( x => x.Uri != "" ) )
        {
            // Comments are left out of these, whatever the canonicalization
            var canonicalization = DocumentTransforms.ParseCanonicalization( reference ) == false
                ? SignedXml.XmlDsigExcC14NTransformUrl
                : reference.TransformChain.Count > 0 && reference.TransformChain[ 0 ] is XmlDsigC14N11Transform or XmlDsigC14N11WithCommentsTransform
                    ? XmlDsigC14N11Transform.AlgorithmUri
                    : SignedXml.XmlDsigC14NTransformUrl;

            var element = signedXml.GetIdElement( document, reference.Uri![ 1.. ] )
                ?? throw new CryptographicException( $"The reference to '{reference.Uri}' is not within the signature." );

            var digest = ElementDigest.Compute( element, canonicalization, ToHashAlgorithm( reference.DigestMethod ) );

            if ( digest.AsSpan().SequenceEqual( reference.DigestValue ) == false )
                return null;
        }

        var error = XadesVerifier.Check( signedXml, document, signatureElement, certificate );
        _isValid = error == null;

        return error;
    }


    /// <summary />
    private static string NotSupported( string what ) => $"The signature has {what}, which is not supported when streaming: use XmlDigSig.";


    /// <summary>
    /// Verifies <c>ds:SignatureValue</c>.
    /// </summary>
    private static bool VerifyValue( SignedXml signedXml, XmlElement signedInfo, X509Certificate2 certificate )
    {
        var (family, algorithm) = signedXml.SignedInfo!.SignatureMethod switch
        {
            EcdsaSha256SignatureDescription.AlgorithmUrl => (KeyFamily.Ecdsa, HashAlgorithmName.SHA256),
            EcdsaSha384SignatureDescription.AlgorithmUrl => (KeyFamily.Ecdsa, HashAlgorithmName.SHA384),
            EcdsaSha512SignatureDescription.AlgorithmUrl => (KeyFamily.Ecdsa, HashAlgorithmName.SHA512),
            SignedXml.XmlDsigRSASHA256Url => (KeyFamily.Rsa, HashAlgorithmName.SHA256),
            SignedXml.XmlDsigRSASHA384Url => (KeyFamily.Rsa, HashAlgorithmName.SHA384),
            SignedXml.XmlDsigRSASHA512Url => (KeyFamily.Rsa, HashAlgorithmName.SHA512),
            var other => throw new CryptographicException( NotSupported( $"the signature method '{other}'" ) ),
        };

        var hash = ElementDigest.Compute( signedInfo, signedXml.SignedInfo.CanonicalizationMethod, algorithm );
        var value = signedXml.SignatureValue ?? [];

        if ( family == KeyFamily.Ecdsa )
        {
            using var ecdsa = certificate.GetECDsaPublicKey();
            return ecdsa != null && ecdsa.VerifyHash( hash, value );
        }

        using var rsa = certificate.GetRSAPublicKey();
        return rsa != null && rsa.VerifyHash( hash, value, algorithm, RSASignaturePadding.Pkcs1 );
    }


    /// <summary />
    private static HashAlgorithmName ToHashAlgorithm( string digestMethod ) => digestMethod switch
    {
        SignedXml.XmlDsigSHA256Url => HashAlgorithmName.SHA256,
        SignedXml.XmlDsigSHA384Url => HashAlgorithmName.SHA384,
        SignedXml.XmlDsigSHA512Url => HashAlgorithmName.SHA512,
        _ => throw new CryptographicException( NotSupported( $"the digest method '{digestMethod}'" ) ),
    };

}
