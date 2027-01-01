using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// The references of a signature which have an XPath transform. Their digests are
/// checked here, with <see cref="PruningXPathTransform" />: <see cref="SignedXml" />
/// would use its own XPath transform, which leaves text out.
/// </summary>
/// <remarks>
/// The transforms cannot just be replaced before <see cref="SignedXml" /> checks
/// the signature. That makes it write <c>ds:SignedInfo</c> again, which may differ
/// from what was signed, such as in its whitespace.
/// </remarks>
internal sealed class XPathReferences
{
    private readonly AndalusSignedXml _signedXml;
    private readonly Reference[] _all;
    private readonly Reference[] _xpath;


    /// <summary />
    private XPathReferences( AndalusSignedXml signedXml )
    {
        _signedXml = signedXml;
        _all = signedXml.SignedInfo!.References.Cast<Reference>().ToArray();
        _xpath = _all.Where( HasXPath ).ToArray();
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
        var element = (XmlElement) source.CloneNode( true );

        foreach ( var (prefix, uri) in source.CreateNavigator()!.GetNamespacesInScope( XmlNamespaceScope.ExcludeXml ) )
        {
            if ( prefix.Length > 0 )
                element.SetAttribute( "xmlns:" + prefix, uri );
        }

        var parent = source.OwnerDocument.CreateElement( "Transform" );
        parent.AppendChild( element );
        transform.LoadInnerXml( parent.ChildNodes );
    }


    /// <summary>
    /// Takes these references out of the signature, so that checking it does not
    /// check their digests. Its value is still checked over the whole of
    /// <c>ds:SignedInfo</c>, these references included.
    /// </summary>
    /// <remarks>
    /// The signature is not valid until <see cref="RestoreAndCheck" /> says so too.
    /// </remarks>
    public static XPathReferences Detach( AndalusSignedXml signedXml )
    {
        var references = new XPathReferences( signedXml );

        if ( references._xpath.Length > 0 )
            references.SetReferences( references._all.Except( references._xpath ) );

        return references;
    }


    /// <summary>
    /// Puts the references back, and checks their digests.
    /// </summary>
    /// <param name="document">Document which the references resolve against.</param>
    /// <param name="isValid">Whether the rest of the signature is valid: if not, nothing is checked.</param>
    public bool RestoreAndCheck( XmlDocument document, bool isValid )
    {
        if ( _xpath.Length == 0 )
            return isValid;

        SetReferences( _all );

        if ( isValid == false || _xpath.All( HasSafeTransforms ) == false )
            return false;

        var expected = _xpath.Select( x => x.DigestValue ).ToArray();


        /*
         * SignedXml computes digests only as part of a signature: the key does
         * not matter, and the signature itself is not used.
         */
        var calculator = new AndalusSignedXml( document );
        calculator.Signature.ObjectList = _signedXml.Signature.ObjectList;

        foreach ( var reference in _xpath )
        {
            reference.TransformChain = Replace( reference.TransformChain );
            calculator.AddReference( reference );
        }

        using var key = new HMACSHA256( [ 0 ] );
        calculator.ComputeSignature( key );

        for ( var i = 0; i < _xpath.Length; i++ )
        {
            if ( expected[ i ] is not { Length: > 0 } digest || digest.AsSpan().SequenceEqual( _xpath[ i ].DigestValue ) == false )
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
    private static bool HasXPath( Reference reference )
    {
        return Transforms( reference.TransformChain ).Any( x => x is XmlDsigXPathTransform );
    }


    /// <summary>
    /// The check which <see cref="SignedXml" /> does on the transforms of the
    /// references which it checks.
    /// </summary>
    private bool HasSafeTransforms( Reference reference )
    {
        return Transforms( reference.TransformChain ).All( x =>
            x.Algorithm is SignedXml.XmlDsigEnvelopedSignatureTransformUrl or SignedXml.XmlDsigBase64TransformUrl
            || _signedXml.SafeCanonicalizationMethods.Contains( x.Algorithm! ) );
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
