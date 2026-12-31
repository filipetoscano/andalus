using System.Xml;

namespace Andalus.Xml.Ubl;

internal static class InternalExtensions
{
    /// <summary />
    internal static XmlElement? Single( this XmlNode node, string xpath )
    {
        return (XmlElement?) node.SelectSingleNode( xpath, UblNs.CreateManager() );
    }


    /// <summary />
    internal static void Remove( this XmlNode node, string xpath )
    {
        var elem = node.SelectSingleNode( xpath, UblNs.CreateManager() )!;
        elem.ParentNode!.RemoveChild( elem );
    }


    /// <summary />
    internal static IEnumerable<XmlElement> Elements( this XmlNode node, string xpath )
    {
        return node.SelectNodes( xpath, UblNs.CreateManager() )!.OfType<XmlElement>();
    }
}
