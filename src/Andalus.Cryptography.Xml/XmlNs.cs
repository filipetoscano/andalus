using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml;

/// <summary />
public class XmlNs
{
    /// <summary />
    public const string DigSig = SignedXml.XmlDsigNamespaceUrl;

    /// <summary />
    public const string Xades132 = "http://uri.etsi.org/01903/v1.3.2#";

    /// <summary />
    public const string Xades141 = "http://uri.etsi.org/01903/v1.4.1#";


    /// <summary>
    /// A new namespace manager, with the prefixes <c>ds</c>, <c>x132</c> and
    /// <c>x141</c>. Each call returns its own instance: the caller may add
    /// prefixes to it, which no other code sees.
    /// </summary>
    public static XmlNamespaceManager CreateManager()
    {
        var mgr = new XmlNamespaceManager( new NameTable() );
        mgr.AddNamespace( "ds", DigSig );
        mgr.AddNamespace( "x132", Xades132 );
        mgr.AddNamespace( "x141", Xades141 );

        return mgr;
    }
}
