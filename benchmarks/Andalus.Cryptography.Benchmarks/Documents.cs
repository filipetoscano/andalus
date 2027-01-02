using Andalus.Xml.Ubl;
using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Benchmarks;

/// <summary>
/// Documents to sign.
/// </summary>
internal static class Documents
{
    /// <summary>
    /// UBL invoice, with as many lines as needed to reach the size.
    /// </summary>
    /// <param name="size">Size in KB, which the last line can exceed.</param>
    public static string Invoice( int size )
    {
        var sb = new StringBuilder();
        sb.Append( $"<Invoice xmlns=\"{UblNs.Invoice}\" xmlns:cac=\"{UblNs.AggregateUrn}\" xmlns:cbc=\"{UblNs.BasicUrn}\">\n" );
        sb.Append( "  <cbc:ID>INV-1</cbc:ID>\n" );

        for ( var i = 1; sb.Length < size * 1024; i++ )
        {
            sb.Append( $"""
              <cac:InvoiceLine>
                <cbc:ID>{i}</cbc:ID>
                <cbc:InvoicedQuantity unitCode="EA">{i % 10 + 1}</cbc:InvoicedQuantity>
                <cbc:LineExtensionAmount currencyID="EUR">{i}.50</cbc:LineExtensionAmount>
                <cac:Item>
                  <cbc:Name>Product {i}</cbc:Name>
                </cac:Item>
              </cac:InvoiceLine>

            """.ReplaceLineEndings( "\n" ) );
        }

        sb.Append( "</Invoice>" );

        return sb.ToString();
    }


    /// <summary />
    public static XmlDocument Load( string xml )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( xml );

        return doc;
    }
}
