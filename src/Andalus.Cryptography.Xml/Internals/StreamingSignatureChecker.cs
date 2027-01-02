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
    private readonly List<(HashAlgorithmName Algorithm, byte[] Digest)> _expected = new();
    private bool _isValid;
    private string? _error;


    /// <summary />
    private StreamingSignatureChecker( XmlElement signatureElement )
    {
        _id = signatureElement.GetAttribute( "Id" );
    }


    /// <summary>
    /// Whether the signature can still be valid.
    /// </summary>
    public bool IsValid => _isValid;


    /// <summary>
    /// Hash algorithms of the digests of the document which the signature has: none
    /// when it is not valid.
    /// </summary>
    public IEnumerable<HashAlgorithmName> Algorithms => _isValid == true ? _expected.Select( x => x.Algorithm ) : [];


    /// <summary>
    /// Checks the signature value, the digests of what is within the signature, and
    /// its XAdES properties.
    /// </summary>
    public static StreamingSignatureChecker Check( XmlElement signatureElement, X509Certificate2 certificate, bool enveloped )
    {
        var checker = new StreamingSignatureChecker( signatureElement );

        try
        {
            checker._error = checker.CheckCore( signatureElement, certificate, enveloped );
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
    /// <param name="getDigest">Actual digest of the document.</param>
    public StreamingVerifySignatureResult Complete( Func<HashAlgorithmName, byte[]> getDigest )
    {
        return new StreamingVerifySignatureResult()
        {
            Id = _id,
            IsValid = _isValid == true
                && _expected.Count > 0
                && _expected.All( x => getDigest( x.Algorithm ).AsSpan().SequenceEqual( x.Digest ) ),
            Error = _error,
        };
    }


    /// <summary>
    /// Sets <see cref="_isValid" />, and returns why it is not, when known.
    /// </summary>
    private string? CheckCore( XmlElement signatureElement, X509Certificate2 certificate, bool enveloped )
    {
        var document = signatureElement.OwnerDocument;
        var signedXml = new AndalusSignedXml( document ) { SignatureFormatValidator = ReferenceChecker.IsValidFormat };
        signedXml.LoadXml( signatureElement );

        var method = signatureElement.SelectSingleNode( "ds:SignedInfo/ds:CanonicalizationMethod", XmlNs.CreateManager() );

        if ( signedXml.SignedInfo!.CanonicalizationMethod != SignedXml.XmlDsigExcC14NTransformUrl || method!.ChildNodes.OfType<XmlElement>().Any() == true )
            return NotSupported( $"the canonicalization method '{signedXml.SignedInfo.CanonicalizationMethod}', or its parameters" );


        /*
         * Every reference must be known to be digested in the same way as here.
         */
        var references = signedXml.SignedInfo.References.Cast<Reference>().ToArray();

        foreach ( var reference in references )
        {
            var transforms = Transforms( reference.TransformChain ).ToList();
            var isDocument = reference.Uri == "";

            if ( isDocument == false && ( reference.Uri is not { Length: > 1 } uri || uri[ 0 ] != '#' || uri.Contains( '(' ) == true ) )
                return NotSupported( $"a reference to '{reference.Uri}'" );

            if ( isDocument == true && enveloped == true )
            {
                if ( transforms.FirstOrDefault()?.Algorithm != SignedXml.XmlDsigEnvelopedSignatureTransformUrl )
                    return NotSupported( "a document reference without the enveloped signature transform" );

                transforms.RemoveAt( 0 );
            }

            if ( transforms is not [ XmlDsigExcC14NTransform { Algorithm: SignedXml.XmlDsigExcC14NTransformUrl } transform ]
                || string.IsNullOrEmpty( transform.InclusiveNamespacesPrefixList ) == false )
                return NotSupported( $"the transforms of the reference to '{reference.Uri}'" );

            if ( isDocument == true )
                _expected.Add( (ToHashAlgorithm( reference.DigestMethod ), reference.DigestValue ?? []) );
        }

        if ( _expected.Count == 0 )
            return "The signature does not sign the document.";


        /*
         * The value is still checked over the whole of ds:SignedInfo, as it was
         * read: taking a reference out only leaves its digest to be checked later.
         */
        SetReferences( signedXml, references.Where( x => x.Uri != "" ) );
        var isValid = signedXml.CheckSignature( certificate, verifySignatureOnly: true );
        SetReferences( signedXml, references );

        if ( isValid == false )
            return null;

        var error = XadesVerifier.Check( signedXml, document, signatureElement, certificate );
        _isValid = error == null;

        return error;
    }


    /// <summary />
    private static string NotSupported( string what ) => $"The signature has {what}, which is not supported when streaming: use XmlDigSig.";


    /// <summary />
    private static HashAlgorithmName ToHashAlgorithm( string digestMethod ) => digestMethod switch
    {
        SignedXml.XmlDsigSHA256Url => HashAlgorithmName.SHA256,
        SignedXml.XmlDsigSHA384Url => HashAlgorithmName.SHA384,
        SignedXml.XmlDsigSHA512Url => HashAlgorithmName.SHA512,
        _ => throw new CryptographicException( NotSupported( $"the digest method '{digestMethod}'" ) ),
    };


    /// <summary />
    private static void SetReferences( SignedXml signedXml, IEnumerable<Reference> references )
    {
        var list = signedXml.SignedInfo!.References;
        list.Clear();
        list.AddRange( references.ToArray() );
    }


    /// <summary />
    private static IEnumerable<Transform> Transforms( TransformChain chain )
    {
        for ( var i = 0; i < chain.Count; i++ )
            yield return chain[ i ];
    }
}
