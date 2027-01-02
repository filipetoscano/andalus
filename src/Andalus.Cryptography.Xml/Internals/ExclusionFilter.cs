using System.Security.Cryptography;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Finds the elements which XPath transforms leave out of a digest, and takes them
/// out of it.
/// </summary>
/// <remarks>
/// <para>
/// Whether an element is left out is only known at its end. So each one which could be
/// is digested, and the digest goes back to where it was if it turns out to be.
/// </para>
/// <para>
/// Each transform is given what the ones before it left: a condition must not see what
/// they leave out, which is also only known later.
/// </para>
/// </remarks>
internal sealed class ExclusionFilter : IDisposable
{
    /// <summary>
    /// Most elements which can be open at once, of those which could be left out: each
    /// has a copy of the digest.
    /// </summary>
    internal const int MaxOpen = 64;


    /// <summary>
    /// An open element which a transform could leave out.
    /// </summary>
    private sealed class Candidate
    {
        public required int Depth { get; init; }
        public required int Rule { get; init; }
        public required long Mark { get; init; }

        /// <summary>
        /// The digest before the element: <c>null</c> when it is left out for sure.
        /// </summary>
        public IncrementalHash? Saved { get; init; }

        /// <summary>
        /// What is known of the elements around it, for the transforms which would not
        /// see this one if it is left out.
        /// </summary>
        public required List<(Candidate Candidate, bool IsMatch, Node[] Nodes)> Around { get; init; }

        /// <summary>
        /// Whether the condition is true so far.
        /// </summary>
        public bool IsMatch { get; set; }

        /// <summary>
        /// Open elements which the condition compares.
        /// </summary>
        public List<Node> Nodes { get; } = new();
    }

    /// <summary />
    /// <param name="Depth">Depth of the element.</param>
    /// <param name="Length">How much of the value its text has so far: negative when it is different.</param>
    private record struct Node( int Depth, int Length );


    private readonly ExclusionRule[] _rules;
    private readonly List<Candidate> _open = new();
    private int _certain;


    /// <summary />
    /// <param name="rules">What each transform leaves out, in order.</param>
    public ExclusionFilter( ExclusionRule[] rules )
    {
        _rules = rules;
    }


    /// <summary>
    /// Whether an element is open which is left out for sure.
    /// </summary>
    public bool IsExcluding => _certain > 0;

    /// <summary>
    /// Whether an element is open which may be left out, or not.
    /// </summary>
    public bool IsUndecided => _open.Count > _certain;


    /// <summary>
    /// Whether the digest must be up to date before <see cref="StartElement" />.
    /// </summary>
    public bool IsStart( XmlReader reader )
    {
        foreach ( var rule in _rules )
        {
            if ( rule.Element.Is( reader.LocalName, reader.NamespaceURI ) == true )
                return true;
        }

        return false;
    }


    /// <summary>
    /// Whether the digest must be up to date before <see cref="EndElement" />.
    /// </summary>
    public bool IsEnd( int depth ) => _open.Count > 0 && _open[ ^1 ].Depth == depth;


    /// <summary />
    /// <param name="reader">Reader, at the element.</param>
    /// <param name="depth">Depth of the element.</param>
    /// <param name="hash">Digest of what is before the element.</param>
    /// <param name="mark">Given back by <see cref="EndElement" /> if the element is left out.</param>
    public void StartElement( XmlReader reader, int depth, IncrementalHash hash, long mark )
    {
        var around = _open.Count;

        for ( var i = 0; i < _rules.Length; i++ )
        {
            if ( _rules[ i ].Element.Is( reader.LocalName, reader.NamespaceURI ) == false )
                continue;

            if ( _open.Count == MaxOpen )
                throw new CryptographicException( $"The document has more than {MaxOpen} elements within each other which the signature could leave out." );

            var isCertain = _rules[ i ].Condition == null;

            _open.Add( new Candidate()
            {
                Depth = depth,
                Rule = i,
                Mark = mark,
                IsMatch = isCertain,
                Saved = isCertain == true ? null : hash.Clone(),
                Around = _open.Take( around )
                    .Where( x => x.Rule > i )
                    .Select( x => (x, x.IsMatch, x.Nodes.ToArray()) )
                    .ToList(),
            } );

            if ( isCertain == true )
                _certain++;
        }


        /*
         * The element can also be one which the conditions of those around it compare.
         */
        for ( var i = 0; i < around; i++ )
        {
            var candidate = _open[ i ];

            if ( candidate.IsMatch == true || _rules[ candidate.Rule ].Condition is not { } condition )
                continue;

            if ( condition.IsDescendant == false && depth != candidate.Depth + 1 )
                continue;

            if ( condition.Node.Is( reader.LocalName, reader.NamespaceURI ) == false )
                continue;

            if ( candidate.Nodes.Count == MaxOpen )
                throw new CryptographicException( $"The document has more than {MaxOpen} elements within each other which an XPath transform compares." );

            candidate.Nodes.Add( new Node( depth, 0 ) );
        }
    }


    /// <summary>
    /// Text, in one or more parts.
    /// </summary>
    public void Text( ReadOnlySpan<char> text )
    {
        foreach ( var candidate in _open )
        {
            for ( var i = 0; i < candidate.Nodes.Count; i++ )
            {
                var node = candidate.Nodes[ i ];

                if ( node.Length < 0 )
                    continue;

                var rest = _rules[ candidate.Rule ].Condition!.Value.AsSpan( node.Length );
                candidate.Nodes[ i ] = node with { Length = rest.StartsWith( text ) == true ? node.Length + text.Length : -1 };
            }
        }
    }


    /// <summary />
    /// <param name="depth">Depth of the element.</param>
    /// <param name="hash">Digest, which changes when the element is left out.</param>
    /// <returns>
    /// When the element is only now known to be left out, what <see cref="StartElement" />
    /// was given.
    /// </returns>
    public long? EndElement( int depth, ref IncrementalHash hash )
    {
        foreach ( var candidate in _open )
        {
            if ( candidate.Nodes.Count == 0 || candidate.Nodes[ ^1 ].Depth != depth )
                continue;

            var condition = _rules[ candidate.Rule ].Condition!;
            var isEqual = candidate.Nodes[ ^1 ].Length == condition.Value.Length;

            candidate.Nodes.RemoveAt( candidate.Nodes.Count - 1 );

            if ( isEqual != condition.IsNotEqual )
            {
                candidate.IsMatch = true;
                candidate.Nodes.Clear();
            }
        }

        long? mark = null;

        while ( IsEnd( depth ) == true )
        {
            var candidate = _open[ ^1 ];
            _open.RemoveAt( _open.Count - 1 );

            if ( candidate.IsMatch == false )
            {
                candidate.Saved!.Dispose();
                continue;
            }

            foreach ( var (other, isMatch, nodes) in candidate.Around )
            {
                other.IsMatch = isMatch;
                other.Nodes.Clear();
                other.Nodes.AddRange( nodes );
            }

            if ( candidate.Saved == null )
            {
                _certain--;
                continue;
            }

            hash.Dispose();
            hash = candidate.Saved;
            mark = candidate.Mark;
        }

        return mark;
    }


    /// <summary />
    public void Dispose()
    {
        foreach ( var candidate in _open )
            candidate.Saved?.Dispose();

        _open.Clear();
    }
}
