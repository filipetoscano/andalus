using Andalus.Cryptography.Xml.Algorithms;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Checks the digests of references with transforms which <see cref="SignedXml" />
/// does not accept: XPath, and Canonical XML 1.1.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="SignedXml.SafeCanonicalizationMethods" /> must not be changed to
/// accept them: although a property of each instance, it is a single list for the
/// whole process. Adding to it is not safe with several threads, and makes other
/// code which uses <see cref="SignedXml" /> accept those transforms too.
/// </para>
/// <para>
/// XPath is evaluated with <see cref="PruningXPathTransform" />, since .NET's own
/// leaves text out. The transforms cannot just be replaced before <see cref="SignedXml" />
/// checks the signature. That makes it write <c>ds:SignedInfo</c> again, which may
/// differ from what was signed, such as in its whitespace.
/// </para>
/// </remarks>
internal sealed class ReferenceChecker
{
    /// <summary>
    /// Canonicalization algorithms which a signature may use.
    /// </summary>
    private static readonly string[] Canonicalizations =
    [
        SignedXml.XmlDsigC14NTransformUrl,
        SignedXml.XmlDsigC14NWithCommentsTransformUrl,
        SignedXml.XmlDsigExcC14NTransformUrl,
        SignedXml.XmlDsigExcC14NWithCommentsTransformUrl,
        XmlDsigC14N11Transform.AlgorithmUri,
        XmlDsigC14N11WithCommentsTransform.AlgorithmUri,
    ];

    private readonly AndalusSignedXml _signedXml;
    private readonly Reference[] _all;
    private readonly Reference[] _detached;


    /// <summary />
    private ReferenceChecker( AndalusSignedXml signedXml )
    {
        _signedXml = signedXml;
        _all = signedXml.SignedInfo!.References.Cast<Reference>().ToArray();
        _detached = _all.Where( IsNotAcceptedByDotNet ).ToArray();
    }


    /// <summary>
    /// Gives each XPath transform the prefixes declared on the elements around it,
    /// such as <c>ds</c> on <c>ds:Signature</c>. <see cref="SignedXml" /> only reads
    /// those on the XPath element itself, and fails on any other.
    /// </summary>
    /// <remarks>
    /// Those prefixes may not be signed: what an expression means must then be
    /// checked with <see cref="XPathAllowList" />.
    /// </remarks>
    public static void LoadNamespaces( SignedXml signedXml, XmlElement signatureElement )
    {
        var ns = XmlNs.CreateManager();
        var references = signedXml.SignedInfo!.References.Cast<Reference>().ToArray();
        var elements = signatureElement.SelectNodes( "ds:SignedInfo/ds:Reference", ns )!;

        if ( elements.Count != references.Length )
            throw new CryptographicException( "The references of the signature were not all read." );

        for ( var i = 0; i < references.Length; i++ )
        {
            var chain = references[ i ].TransformChain;
            var transforms = elements[ i ]!.SelectNodes( "ds:Transforms/ds:Transform", ns )!;

            if ( transforms.Count != chain.Count )
                throw new CryptographicException( "The transforms of the signature were not all read." );

            for ( var j = 0; j < chain.Count; j++ )
            {
                if ( chain[ j ] is XmlDsigXPathTransform transform )
                    LoadNamespaces( transform, transforms[ j ]! );
            }
        }
    }


    /// <summary />
    private static void LoadNamespaces( XmlDsigXPathTransform transform, XmlNode transformElement )
    {
        // The same one which the transform has read
        var source = transformElement.ChildNodes.OfType<XmlElement>().First( x => x.LocalName == "XPath" );

        // In another document: creating nodes in the caller's would change it
        var document = new XmlDocument();
        var element = (XmlElement) document.ImportNode( source, true );

        foreach ( var (prefix, uri) in source.CreateNavigator()!.GetNamespacesInScope( XmlNamespaceScope.ExcludeXml ) )
        {
            if ( prefix.Length > 0 )
                element.SetAttribute( "xmlns:" + prefix, uri );
        }

        var parent = document.CreateElement( "Transform" );
        parent.AppendChild( element );
        transform.LoadInnerXml( parent.ChildNodes );
    }


    /// <summary>
    /// Whether the signature canonicalizes <c>ds:SignedInfo</c> with an algorithm
    /// which it may use: see <see cref="SignedXml.SignatureFormatValidator" />.
    /// </summary>
    public static bool IsValidFormat( SignedXml signedXml )
    {
        // Truncated values are for HMAC only, and no HMAC signature is valid here
        return signedXml.SignedInfo!.SignatureLength == null
            && Canonicalizations.Contains( signedXml.SignedInfo.CanonicalizationMethod );
    }


    /// <summary>
    /// Takes these references out of the signature, so that checking it does not
    /// check their digests. Its value is still checked over the whole of
    /// <c>ds:SignedInfo</c>, these references included.
    /// </summary>
    /// <remarks>
    /// The signature is not valid until <see cref="RestoreAndCheck" /> says so too.
    /// </remarks>
    public static ReferenceChecker Detach( AndalusSignedXml signedXml )
    {
        var checker = new ReferenceChecker( signedXml );

        if ( checker._detached.Length > 0 )
            checker.SetReferences( checker._all.Except( checker._detached ) );

        return checker;
    }


    /// <summary>
    /// Puts the references back, and checks their digests.
    /// </summary>
    /// <param name="document">Document which the references resolve against.</param>
    /// <param name="signatureElement">Signature, which references can also resolve within.</param>
    /// <param name="isValid">Whether the rest of the signature is valid: if not, nothing is checked.</param>
    public bool RestoreAndCheck( XmlDocument document, XmlElement signatureElement, bool isValid )
    {
        if ( _detached.Length == 0 )
            return isValid;

        SetReferences( _all );

        if ( isValid == false || _detached.All( HasSafeTransforms ) == false )
            return false;

        var expected = _detached.Select( x => x.DigestValue ).ToArray();


        /*
         * SignedXml computes digests only as part of a signature: the key does
         * not matter, and the signature itself is not used.
         */
        var calculator = new AndalusSignedXml( document ) { SignatureElement = signatureElement };
        calculator.Signature.ObjectList = _signedXml.Signature.ObjectList;

        foreach ( var reference in _detached )
        {
            reference.TransformChain = Replace( reference.TransformChain );
            calculator.AddReference( reference );
        }

        using var key = new HMACSHA256( [ 0 ] );
        calculator.ComputeSignature( key );

        for ( var i = 0; i < _detached.Length; i++ )
        {
            if ( expected[ i ] is not { Length: > 0 } digest || digest.AsSpan().SequenceEqual( _detached[ i ].DigestValue ) == false )
                return false;
        }

        return true;
    }


    /// <summary />
    private void SetReferences( IEnumerable<Reference> references )
    {
        var list = _signedXml.SignedInfo!.References;
        var items = references.ToArray();

        list.Clear();
        list.AddRange( items );
    }


    /// <summary />
    private static bool IsNotAcceptedByDotNet( Reference reference )
    {
        return Transforms( reference.TransformChain ).Any( x => x.Algorithm
            is SignedXml.XmlDsigXPathTransformUrl
            or XmlDsigC14N11Transform.AlgorithmUri
            or XmlDsigC14N11WithCommentsTransform.AlgorithmUri );
    }


    /// <summary>
    /// The check which <see cref="SignedXml" /> does on the transforms of the
    /// references which it checks: others, such as XSLT, are not safe.
    /// </summary>
    private static bool HasSafeTransforms( Reference reference )
    {
        return Transforms( reference.TransformChain ).All( x =>
            x.Algorithm is SignedXml.XmlDsigEnvelopedSignatureTransformUrl or SignedXml.XmlDsigBase64TransformUrl or SignedXml.XmlDsigXPathTransformUrl
            || Canonicalizations.Contains( x.Algorithm ) );
    }


    /// <summary />
    private static TransformChain Replace( TransformChain chain )
    {
        var replaced = new TransformChain();

        foreach ( var transform in Transforms( chain ) )
            replaced.Add( PruningXPathTransform.Replace( transform ) );

        return replaced;
    }


    /// <summary />
    private static IEnumerable<Transform> Transforms( TransformChain chain )
    {
        for ( var i = 0; i < chain.Count; i++ )
            yield return chain[ i ];
    }
}
