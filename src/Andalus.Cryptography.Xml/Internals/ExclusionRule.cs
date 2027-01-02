using System.Security.Cryptography.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// An XPath transform which can be evaluated while reading: it leaves out some
/// elements, which depend only on what they contain.
/// </summary>
/// <remarks>
/// One of these, with <c>=</c> or <c>!=</c>:
/// <list type="bullet">
/// <item><c>not( ancestor-or-self::p:E )</c></item>
/// <item><c>not( ancestor-or-self::p:E[ q:Child != 'value' ] )</c></item>
/// <item><c>not( ancestor-or-self::p:E[ .//q:Descendant != 'value' ] )</c></item>
/// </list>
/// </remarks>
/// <param name="Element">Name of the elements to leave out.</param>
/// <param name="Condition">Which of them: <c>null</c> for all.</param>
internal sealed record ExclusionRule( ExclusionRule.Name Element, ExclusionRule.Predicate? Condition )
{
    /// <summary />
    internal readonly record struct Name( string LocalName, string Namespace )
    {
        /// <summary />
        public bool Is( string localName, string ns ) => localName == this.LocalName && ns == this.Namespace;
    }

    /// <summary>
    /// True when any of the nodes is equal to the value; or different from it, when
    /// <paramref name="IsNotEqual" />. So false when there are none.
    /// </summary>
    internal sealed record Predicate( Name Node, bool IsDescendant, bool IsNotEqual, string Value );


    /// <summary />
    /// <returns><c>null</c> when the expression is any other one.</returns>
    public static ExclusionRule? Parse( XmlDsigXPathTransform transform )
    {
        return XPathAllowList.Parse( transform, out _ ) switch
        {
            [ "not", "(", "ancestor-or-self", "::", var element, ")" ]
                when ToName( element ) is { } name
                => new ExclusionRule( name, null ),

            [ "not", "(", "ancestor-or-self", "::", var element, "[", var node, ( "=" or "!=" ) and var op, [ '\'', .. var value ], "]", ")" ]
                when ToName( element ) is { } name && ToName( node ) is { } child
                => new ExclusionRule( name, new Predicate( child, IsDescendant: false, op == "!=", value ) ),

            [ "not", "(", "ancestor-or-self", "::", var element, "[", ".", "//", var node, ( "=" or "!=" ) and var op, [ '\'', .. var value ], "]", ")" ]
                when ToName( element ) is { } name && ToName( node ) is { } descendant
                => new ExclusionRule( name, new Predicate( descendant, IsDescendant: true, op == "!=", value ) ),

            _ => null,
        };
    }


    /// <summary>
    /// Name in a token of <see cref="XPathAllowList" />: <c>local{namespace}</c>.
    /// </summary>
    private static Name? ToName( string token )
    {
        // Not an operator, a literal, nor a wildcard
        if ( System.Xml.XmlConvert.IsStartNCNameChar( token[ 0 ] ) == false )
            return null;

        var brace = token.IndexOf( '{' );

        return brace < 0
            ? new Name( token, "" )
            : new Name( token[ ..brace ], token[ ( brace + 1 )..^1 ] );
    }
}
