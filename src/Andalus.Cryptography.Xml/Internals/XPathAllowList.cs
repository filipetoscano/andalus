using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// The XPath transforms which the caller allows in a signature.
/// </summary>
/// <remarks>
/// Expressions are compared by what they mean, as far as names go: each prefix is
/// replaced with its namespace, and whitespace between tokens is ignored. So
/// <c>not(ancestor-or-self::ds:Signature)</c> is the same as
/// <c>not( ancestor-or-self::sig:Signature )</c>, when <c>ds</c> and <c>sig</c> are
/// the same namespace; and is not when they are different ones. Other ways to
/// write the same expression are not recognized.
/// </remarks>
internal sealed class XPathAllowList
{
    private readonly List<List<string>> _allowed = new();


    /// <summary />
    /// <exception cref="ArgumentException">
    /// An expression is not valid, or has a prefix without a namespace.
    /// </exception>
    public XPathAllowList( IEnumerable<XPathExclusion>? allowed )
    {
        foreach ( var exclusion in allowed ?? [] )
        {
            var tokens = Parse( exclusion.ToTransform(), out _ )
                ?? throw new ArgumentException( $"Allowed XPath '{exclusion.XPath}' is not valid, or has a prefix which is not in its namespaces.", nameof( allowed ) );

            _allowed.Add( tokens );
        }
    }


    /// <summary>
    /// Why the signature's XPath transforms are not allowed: <c>null</c> when they
    /// all are, or there are none. Does not evaluate them.
    /// </summary>
    public string? Check( SignedXml signedXml )
    {
        foreach ( Reference reference in signedXml.SignedInfo!.References )
        {
            for ( var i = 0; i < reference.TransformChain.Count; i++ )
            {
                if ( reference.TransformChain[ i ] is not XmlDsigXPathTransform transform )
                    continue;

                var tokens = Parse( transform, out var xpath );

                if ( tokens == null || _allowed.Any( x => x.SequenceEqual( tokens ) ) == false )
                    return $"The signature has an XPath transform which is not allowed: {xpath}";
            }
        }

        return null;
    }


    /// <summary>
    /// The tokens of the expression, with namespaces in place of prefixes.
    /// </summary>
    /// <returns><c>null</c> when it is not valid, or has an unknown prefix.</returns>
    internal static List<string>? Parse( XmlDsigXPathTransform transform, out string xpath )
    {
        // The expression and namespaces which are evaluated
        var element = transform.GetXml().ChildNodes.OfType<XmlElement>().First();
        xpath = element.InnerXml.Trim();

        var namespaces = new XmlNamespaceManager( new NameTable() );

        foreach ( XmlAttribute attr in element.Attributes )
        {
            if ( attr.Prefix == "xmlns" )
                namespaces.AddNamespace( attr.LocalName, attr.Value );
        }

        return Tokenize( xpath, namespaces );
    }


    /// <summary>
    /// Splits an XPath 1.0 expression into tokens.
    /// </summary>
    private static List<string>? Tokenize( string xpath, XmlNamespaceManager namespaces )
    {
        var tokens = new List<string>();
        var i = 0;

        while ( i < xpath.Length )
        {
            var c = xpath[ i ];
            var start = i;

            if ( c is ' ' or '\t' or '\r' or '\n' )
            {
                i++;
            }
            else if ( c is '\'' or '"' )
            {
                // Literal: as it is, but for which quotes it has
                var end = xpath.IndexOf( c, i + 1 );

                if ( end < 0 )
                    return null;

                tokens.Add( "'" + xpath[ ( i + 1 )..end ] );
                i = end + 1;
            }
            else if ( XmlConvert.IsStartNCNameChar( c ) == true )
            {
                var name = ReadName( xpath, ref i );
                var ns = "";

                // A prefix, unless it is an axis, as in self::x
                if ( At( xpath, i ) == ':' && At( xpath, i + 1 ) != ':' )
                {
                    i++;

                    if ( namespaces.LookupNamespace( name ) is not { Length: > 0 } uri )
                        return null;

                    ns = uri;

                    if ( At( xpath, i ) == '*' )
                    {
                        name = "*";
                        i++;
                    }
                    else if ( XmlConvert.IsStartNCNameChar( At( xpath, i ) ) == true )
                    {
                        name = ReadName( xpath, ref i );
                    }
                    else
                    {
                        return null;
                    }
                }

                // Local name first: it cannot have a brace, whatever the namespace has
                tokens.Add( ns.Length > 0 ? $"{name}{{{ns}}}" : name );
            }
            else if ( char.IsAsciiDigit( c ) == true || ( c == '.' && char.IsAsciiDigit( At( xpath, i + 1 ) ) == true ) )
            {
                while ( char.IsAsciiDigit( At( xpath, i ) ) == true || At( xpath, i ) == '.' )
                    i++;

                tokens.Add( xpath[ start..i ] );
            }
            else if ( i + 1 < xpath.Length && xpath.Substring( i, 2 ) is "::" or "//" or ".." or "!=" or "<=" or ">=" )
            {
                i += 2;
                tokens.Add( xpath[ start..i ] );
            }
            else if ( "()[]@,/|+-=<>*$.".Contains( c ) == true )
            {
                i++;
                tokens.Add( xpath[ start..i ] );
            }
            else
            {
                return null;
            }
        }

        return tokens.Count > 0 ? tokens : null;
    }


    /// <summary />
    private static string ReadName( string xpath, ref int i )
    {
        var start = i;

        while ( i < xpath.Length && XmlConvert.IsNCNameChar( xpath[ i ] ) == true )
            i++;

        return xpath[ start..i ];
    }


    /// <summary />
    private static char At( string xpath, int i ) => i < xpath.Length ? xpath[ i ] : '\0';
}
