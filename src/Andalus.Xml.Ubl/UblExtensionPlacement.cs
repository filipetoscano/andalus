using Andalus.Cryptography.Xml;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Xml.Ubl;

/// <summary />
public class UblExtensionPlacement : IEnvelopedSignaturePlacement
{
    private readonly string _role;
    private readonly string? _partyIdentification;



    /// <summary />
    public UblExtensionPlacement( string role, string? partyIdentification = null )
    {
        _role = role;
        _partyIdentification = partyIdentification;
    }


    /// <inheritdoc />
    public List<Transform>? GetTransforms()
    {
        return GetXPathExclusions( _role ).Select( x => (Transform) x.ToTransform() ).ToList();
    }


    /// <inheritdoc />
    public PlacementNeeds GetNeeds( XmlQualifiedName child ) => (child.Name, child.Namespace) switch
    {
        ("UBLExtensions", UblNs.ExtensionUrn ) => PlacementNeeds.Content,
        ("AccountingSupplierParty", UblNs.AggregateUrn ) => PlacementNeeds.Element,
        _ => PlacementNeeds.None,
    };


    /// <summary>
    /// The XPath transforms in signatures with these roles, to allow them when
    /// verifying: see <see cref="XmlDigSig.Verify" />.
    /// </summary>
    /// <remarks>
    /// Each signature leaves out the extensions and <c>cac:Signature</c> of other
    /// signatures, so that they can be added later.
    /// </remarks>
    /// <param name="roles">Roles, as given when signing.</param>
    public static List<XPathExclusion> GetXPathExclusions( params string[] roles )
    {
        return roles.SelectMany( GetXPathExclusions ).ToList();
    }


    /// <summary />
    private static IEnumerable<XPathExclusion> GetXPathExclusions( string role )
    {
        var sigId = "urn:oasis:names:specification:ubl:signature:" + role;

        var excludeOtherUblSigs = XPathExclusion.From(
            $"not( ancestor-or-self::ext:UBLExtension[ .//sbc:ReferencedSignatureID != '{sigId}' ] )",
            ("ext", UblNs.ExtensionUrn),
            ("sbc", UblNs.SignatureBasicUrn) );

        var excludeOtherSigs = XPathExclusion.From(
            $"not( ancestor-or-self::cac:Signature[ cbc:ID != '{sigId}' ] )",
            ("cac", UblNs.AggregateUrn),
            ("cbc", UblNs.BasicUrn) );

        return [ excludeOtherSigs, excludeOtherUblSigs ];
    }


    /// <inheritdoc />
    public void PreSignature( XmlDocument document )
    {
        /*
         * 
         */
        var root = document.DocumentElement!;
        var extensions = root.Single( " cec:UBLExtensions" );

        if ( extensions == null )
        {
            extensions = document.CreateElement( "cec:UBLExtensions", UblNs.ExtensionUrn );
            root.PrependChild( extensions );
        }


        /*
         * How many digital signatures?
         */
        var count = 1 + extensions.Elements( " cec:UBLExtension[ cec:ExtensionURI = 'urn:oasis:names:specification:ubl:dsig:enveloped:xades' ] " ).Count();

        var sigId = "urn:oasis:names:specification:ubl:signature:" + _role;
        var sigInfoId = "urn:oasis:names:specification:ubl:signature:" + count;


        /*
         * Insert cac:Signature before cac:AccountingSupplierParty
         */
        var bodySig = (XmlElement) document.ImportNode( _bodySignature.Value, true );
        bodySig.Single( " cbc:ID " )!.InnerText = sigId;

        if ( _partyIdentification != null )
            bodySig.Single( " cac:SignatoryParty/cac:PartyIdentification/cbc:ID " )!.InnerText = _partyIdentification;
        else
            bodySig.Remove( " cac:SignatoryParty " );

        var supplier = root.Single( " cac:AccountingSupplierParty " )!;
        root.InsertBefore( bodySig, supplier );
        bodySig.RemoveAttribute( "xmlns:cac" );
        bodySig.RemoveAttribute( "xmlns:cbc" );


        /*
         * Append cec:UBLExtension
         */
        var extension = (XmlElement) document.ImportNode( _extension.Value, true );

        var sigInfo = extension.Single( " .//sac:SignatureInformation " )!;
        sigInfo.Single( " cbc:ID " )!.InnerText = sigInfoId;
        sigInfo.Single( " sbc:ReferencedSignatureID " )!.InnerText = sigId;

        extensions.AppendChild( extension );
    }


    /// <inheritdoc />
    public void PlaceSignature( XmlDocument document, XmlElement signature )
    {
        if ( signature.OwnerDocument != document )
            throw new ArgumentException( "Signature must have same owner document." );


        /*
         * 
         */
        var root = document.DocumentElement!;
        var sigId = "urn:oasis:names:specification:ubl:signature:" + _role;
        var xpath = $" .//sac:SignatureInformation[ sbc:ReferencedSignatureID = '{sigId}' ] ";

        var sigInfo = root.Single( xpath )!;
        sigInfo.AppendChild( signature );
    }


    /// <summary />
    private static Lazy<XmlElement> _extension = new Lazy<XmlElement>( () =>
    {
        using var resx = typeof( UblExtensionPlacement ).Assembly.GetManifestResourceStream( "Andalus.Xml.Ubl.Resources.UblExtension.xml" );

        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.Load( resx! );

        return doc.DocumentElement!;
    } );


    /// <summary />
    private static Lazy<XmlElement> _bodySignature = new Lazy<XmlElement>( () =>
    {
        using var resx = typeof( UblExtensionPlacement ).Assembly.GetManifestResourceStream( "Andalus.Xml.Ubl.Resources.BodySignature.xml" );

        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.Load( resx! );

        return doc.DocumentElement!;
    } );
}
