using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Internals;

/// <summary>
/// Passes its input through, and keeps a copy of it. As the last transform of a
/// reference, the copy is exactly the content which the reference's digest is
/// computed over.
/// </summary>
/// <remarks>
/// Accepts streams only: <see cref="SignedXml" /> canonicalizes the output of a
/// previous transform which is not one, just as it does before hashing.
/// </remarks>
internal sealed class CaptureTransform : Transform
{
    private byte[]? _content;


    /// <summary />
    public CaptureTransform()
    {
        // SignedXml rejects transforms which it does not know to be safe
        Algorithm = SignedXml.XmlDsigExcC14NTransformUrl;
    }


    /// <inheritdoc />
    public override Type[] InputTypes => [ typeof( Stream ) ];

    /// <inheritdoc />
    public override Type[] OutputTypes => [ typeof( Stream ) ];


    /// <inheritdoc />
    public override void LoadInnerXml( XmlNodeList nodeList )
    {
    }


    /// <inheritdoc />
    protected override XmlNodeList? GetInnerXml() => null;


    /// <inheritdoc />
    public override void LoadInput( object obj )
    {
        using var copy = new MemoryStream();
        ( (Stream) obj ).CopyTo( copy );

        _content = copy.ToArray();
    }


    /// <inheritdoc />
    public override object GetOutput() => new MemoryStream( _content!, writable: false );


    /// <inheritdoc />
    public override object GetOutput( Type type )
    {
        if ( type != typeof( Stream ) && type.IsSubclassOf( typeof( Stream ) ) == false )
            throw new ArgumentException( "Output must be a stream.", nameof( type ) );

        return GetOutput();
    }


    /// <summary>
    /// The content as a document: <c>null</c> when it was not captured, or is
    /// not a well-formed document.
    /// </summary>
    public XmlDocument? ToDocument()
    {
        if ( _content == null )
            return null;

        var settings = new XmlReaderSettings()
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
        };

        var document = new XmlDocument() { PreserveWhitespace = true, XmlResolver = null };

        try
        {
            using var reader = XmlReader.Create( new MemoryStream( _content, writable: false ), settings );
            document.Load( reader );
        }
        catch ( XmlException )
        {
            return null;
        }

        return document;
    }
}
