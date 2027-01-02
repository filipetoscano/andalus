using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml;

/// <summary>
/// Interface for placement strategy of enveloped signatures.
/// </summary>
public interface IEnvelopedSignaturePlacement
{
    /// <summary>
    /// Transforms of the signature, which come after the enveloped signature one.
    /// </summary>
    List<Transform>? GetTransforms();

    /// <summary>
    /// What the placement needs of a child of the document element.
    /// </summary>
    /// <remarks>
    /// Only for <see cref="StreamingXmlDigSig" />, which gives the placement a document
    /// with no more than that: processing instructions stand for what was left out. By
    /// default, everything, so that any placement works: but the whole document is then
    /// loaded in memory.
    /// </remarks>
    /// <param name="child">Name of the element.</param>
    PlacementNeeds GetNeeds( XmlQualifiedName child ) => PlacementNeeds.Content;

    /// <summary>
    /// Changes the document before it is signed. When streaming, it can only add to it.
    /// </summary>
    void PreSignature( XmlDocument document );

    /// <summary>
    /// Places the enveloped signature into the document.
    /// </summary>
    /// <param name="document">Document.</param>
    /// <param name="signature">Signature.</param>
    /// <remarks>
    /// This method is called after signing. Except when streaming: it is then called
    /// before, can only add to the document, and is given an empty element in place of
    /// the signature.
    /// </remarks>
    void PlaceSignature( XmlDocument document, XmlElement signature );
}
