namespace Andalus.Cryptography.Xml;

/// <summary>
/// What a placement needs to find in the document, of a child of the document element.
/// </summary>
public enum PlacementNeeds
{
    /// <summary>
    /// Nothing: the placement does not see the element.
    /// </summary>
    None,

    /// <summary>
    /// That it is there: the element and its attributes, but not what is within it.
    /// </summary>
    Element,

    /// <summary>
    /// The element, and all that is within it.
    /// </summary>
    Content,
}
