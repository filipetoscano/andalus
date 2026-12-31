using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;

namespace Andalus.Cryptography.Xml;

/// <summary>
/// XAdES, ETSI TS 101 903 V1.3.2
/// </summary>
/// <remarks>
/// Uses <c>xades:SigningCertificate</c>.
/// </remarks>
public class XadesTs101903
{
    /// <summary />
    public static XmlElement BuildXadesObject(
        XmlDocument document,
        X509Certificate2 certificate,
        string? propertiesId )
    {
        if ( document.PreserveWhitespace == false )
            throw new InvalidOperationException( "Expected XML document to be initialized with PreserveWhitespace = true" );

        var bytes = SHA256.HashData( certificate.RawData );


        /*
         * 
         */
        string id = propertiesId ?? "xades-" + Guid.NewGuid().ToString();


        /*
         * 
         */
        var elem = (XmlElement) document.ImportNode( _fragment.Value, true );

        elem.SelectSingleNode( " //x132:SignedProperties/@Id ", XmlNs.Manager )!.Value = id;
        elem.SelectSingleNode( " //x132:SigningTime ", XmlNs.Manager )!.InnerText = XmlConvert.ToString( DateTime.UtcNow, XmlDateTimeSerializationMode.Utc );
        elem.SelectSingleNode( " //ds:DigestValue ", XmlNs.Manager )!.InnerText = Convert.ToBase64String( bytes );
        elem.SelectSingleNode( " //ds:X509IssuerName ", XmlNs.Manager )!.InnerText = certificate.Issuer;
        elem.SelectSingleNode( " //ds:X509SerialNumber ", XmlNs.Manager )!.InnerText = HexToDecimal( certificate.SerialNumber );

        return elem;
    }


    /// <summary />
    private static string HexToDecimal( string hex )
    {
        // Ensure positive by prefixing 0 if leading nibble >= 8
        if ( "89ABCDEFabcdef".Contains( hex[ 0 ] ) )
            hex = "0" + hex;

        var value = BigInteger.Parse( hex, NumberStyles.HexNumber );
        return value.ToString();
    }


    /// <summary />
    private static Lazy<XmlElement> _fragment = new Lazy<XmlElement>( () =>
    {
        using var resx = typeof( XadesTs101903 ).Assembly.GetManifestResourceStream( "Andalus.Cryptography.Xml.Resources.XadesTs101903.xml" );

        var doc = new XmlDocument();
        doc.Load( resx! );

        return doc.DocumentElement!;
    } );
}
