using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// What is added to a document while it is read: a signature, and what its placement
/// adds with it.
/// </summary>
internal sealed class Insertions
{
    /// <summary />
    /// <param name="Depth">Depth of its elements in the document.</param>
    /// <param name="Xml">
    /// Within an element which has the namespaces of where it is added.
    /// </param>
    internal sealed record Fragment( int Depth, string Xml );


    /// <summary>
    /// The signature is the first child of the document element.
    /// </summary>
    public static Insertions First { get; } = new() { IsFirst = true };

    /// <summary>
    /// The signature is the last child of the document element.
    /// </summary>
    public static Insertions Last { get; } = new() { IsLast = true };


    /// <summary />
    public bool IsFirst { get; private init; }

    /// <summary />
    public bool IsLast { get; private init; }

    /// <summary>
    /// Prefix of the element which stands for the signature, which is not known yet: no
    /// other can have it.
    /// </summary>
    public string SignaturePrefix { get; } = "s" + Guid.NewGuid().ToString( "N" );

    /// <summary>
    /// By the node which each is added before: see <see cref="XmlStreamConsumer.Node" />.
    /// </summary>
    public Dictionary<long, List<Fragment>> Fragments { get; } = new();


    /// <summary />
    public void Add( long before, Fragment fragment )
    {
        if ( this.Fragments.TryGetValue( before, out var list ) == false )
            this.Fragments.Add( before, list = new() );

        list.Add( fragment );
    }


    /// <summary>
    /// Namespaces where the signature is, from a reader which is at it, or around it.
    /// </summary>
    public IDictionary<string, string> GetNamespaces( XmlReader reader )
    {
        var namespaces = ( (IXmlNamespaceResolver) reader ).GetNamespacesInScope( XmlNamespaceScope.ExcludeXml );
        namespaces.Remove( this.SignaturePrefix );

        return namespaces;
    }
}
