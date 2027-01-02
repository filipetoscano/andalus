using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Placements;

/// <summary>
/// Places the signature as the last child of the document element.
/// </summary>
public class LastChildPlacement : IEnvelopedSignaturePlacement
{
    /// <inheritdoc />
    public List<Transform>? GetTransforms()
    {
        return null;
    }


    /// <inheritdoc />
    public PlacementNeeds GetNeeds( XmlQualifiedName child ) => PlacementNeeds.None;


    /// <inheritdoc />
    public void PlaceSignature( XmlDocument document, XmlElement signature )
    {
        if ( signature.OwnerDocument != document )
            throw new ArgumentException( "Signature must have same owner document." );

        document.DocumentElement!.AppendChild( signature );
    }


    /// <inheritdoc />
    public void PreSignature( XmlDocument document )
    {
    }
}
