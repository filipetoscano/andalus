using System.Collections.ObjectModel;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml;

/// <summary>
/// An XPath transform, which leaves content out of a signature: to sign with, or
/// to allow when verifying. Cannot be changed once created.
/// </summary>
public sealed class XPathExclusion
{
    private readonly ReadOnlyDictionary<string, string>? _namespaces;


    /// <summary>
    /// Expression which is true for the content to sign, such as
    /// <c>not( ancestor-or-self::ds:Signature )</c>.
    /// </summary>
    public required string XPath { get; init; }

    /// <summary>
    /// Namespaces of the prefixes in <see cref="XPath" />, by prefix.
    /// </summary>
    /// <remarks>
    /// This is a copy: later changes to the dictionary which it was set from have
    /// no effect.
    /// </remarks>
    public IReadOnlyDictionary<string, string>? Namespaces
    {
        get => _namespaces;
        init => _namespaces = value == null ? null : new Dictionary<string, string>( value ).AsReadOnly();
    }


    /// <summary>
    /// Creates an exclusion from an expression, and the namespaces of its prefixes.
    /// </summary>
    /// <example>
    /// <code>
    /// XPathExclusion.From( "not( ancestor-or-self::ns:unsigned )", ("ns", "urn:xx") )
    /// </code>
    /// </example>
    /// <param name="xpath">Expression which is true for the content to sign.</param>
    /// <param name="namespaces">Each prefix in the expression, with its namespace.</param>
    /// <exception cref="ArgumentException">
    /// The expression is empty, or a prefix is given more than once.
    /// </exception>
    public static XPathExclusion From( string xpath, params (string Prefix, string Namespace)[] namespaces )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace( xpath );
        ArgumentNullException.ThrowIfNull( namespaces );

        var byPrefix = new Dictionary<string, string>();

        foreach ( var (prefix, ns) in namespaces )
            byPrefix.Add( prefix, ns );

        return new XPathExclusion() { XPath = xpath, Namespaces = byPrefix };
    }


    /// <summary />
    public XmlDsigXPathTransform ToTransform()
    {
        var frag = new XmlDocument() { PreserveWhitespace = true };
        frag.LoadXml( "<XPath />" );

        var elem = frag.DocumentElement!;
        elem.InnerText = this.XPath;

        if ( this.Namespaces != null )
        {
            foreach ( var kv in this.Namespaces )
            {
                var attr = frag.CreateAttribute( "xmlns", kv.Key, "http://www.w3.org/2000/xmlns/" );
                attr.Value = kv.Value;

                elem.Attributes.Append( attr );
            }
        }

        var transform = new XmlDsigXPathTransform();
        transform.LoadInnerXml( frag.SelectNodes( " //* " )! );

        return transform;
    }
}
