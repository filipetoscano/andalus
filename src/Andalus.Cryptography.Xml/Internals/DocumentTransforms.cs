using Andalus.Cryptography.Xml.Algorithms;
using System.Security.Cryptography.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// What the transforms of a reference do, when it can be done while reading.
/// </summary>
/// <param name="IsInclusive">Canonicalization: see <see cref="StreamingCanonicalizer" />.</param>
/// <param name="Exclusions">What XPath transforms leave out, in order.</param>
internal sealed record DocumentTransforms( bool IsInclusive, ExclusionRule[] Exclusions )
{
    /// <summary>
    /// Transforms of a reference to the document.
    /// </summary>
    /// <param name="reference">Reference.</param>
    /// <param name="isEnveloped">Whether the signature is in the document.</param>
    /// <param name="unsupported">What is not supported, when <c>null</c> is returned.</param>
    public static DocumentTransforms? Parse( Reference reference, bool isEnveloped, out string unsupported )
    {
        var transforms = ToList( reference.TransformChain );
        var exclusions = new List<ExclusionRule>();
        unsupported = "";

        if ( isEnveloped == true )
        {
            if ( transforms.FirstOrDefault()?.Algorithm != SignedXml.XmlDsigEnvelopedSignatureTransformUrl )
            {
                unsupported = "a document reference without the enveloped signature transform";
                return null;
            }

            transforms.RemoveAt( 0 );
        }

        while ( transforms.FirstOrDefault() is XmlDsigXPathTransform xpath )
        {
            if ( ExclusionRule.Parse( xpath ) is not { } rule )
            {
                unsupported = "an XPath transform other than not( ancestor-or-self::x ), where x can have a condition on a child or descendant element";
                return null;
            }

            exclusions.Add( rule );
            transforms.RemoveAt( 0 );
        }

        if ( ParseCanonicalization( transforms ) is not { } isInclusive )
        {
            unsupported = $"the transforms of the reference to '{reference.Uri}'";
            return null;
        }

        return new DocumentTransforms( isInclusive, [ .. exclusions ] );
    }


    /// <summary>
    /// Whether the canonicalization of a reference is inclusive, when it has no other
    /// transforms.
    /// </summary>
    /// <returns><c>null</c> when it has.</returns>
    public static bool? ParseCanonicalization( Reference reference ) => ParseCanonicalization( ToList( reference.TransformChain ) );


    /// <summary />
    private static bool? ParseCanonicalization( List<Transform> transforms )
    {
        // What a reference has by default
        if ( transforms.Count == 0 )
            return true;

        if ( transforms.Count > 1 )
            return null;


        /*
         * With comments or without is the same: a reference such as "" leaves them
         * out before its transforms.
         */
        return transforms[ 0 ].Algorithm switch
        {
            SignedXml.XmlDsigC14NTransformUrl
                or SignedXml.XmlDsigC14NWithCommentsTransformUrl
                or XmlDsigC14N11Transform.AlgorithmUri
                or XmlDsigC14N11WithCommentsTransform.AlgorithmUri => true,

            SignedXml.XmlDsigExcC14NTransformUrl
                or SignedXml.XmlDsigExcC14NWithCommentsTransformUrl when HasPrefixList( transforms[ 0 ] ) == false => false,

            _ => null,
        };
    }


    /// <summary>
    /// Whether exclusive canonicalization treats some prefixes as the inclusive one does.
    /// </summary>
    private static bool HasPrefixList( Transform transform )
    {
        return transform is not XmlDsigExcC14NTransform exclusive || string.IsNullOrEmpty( exclusive.InclusiveNamespacesPrefixList ) == false;
    }


    /// <summary />
    private static List<Transform> ToList( TransformChain chain )
    {
        var list = new List<Transform>();

        for ( var i = 0; i < chain.Count; i++ )
            list.Add( chain[ i ] );

        return list;
    }
}
