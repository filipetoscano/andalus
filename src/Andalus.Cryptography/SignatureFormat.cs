using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;

namespace Andalus.Cryptography;

/// <summary />
public class SignatureFormat
{
    /// <summary>
    /// IEEE P1363 (r||s) → DER SEQUENCE { INTEGER r, INTEGER s }
    /// </summary>
    public static byte[] ConvertIeeeP1363ToDer( byte[] ieee, BigInteger order )
    {
        var rs = PlainDsaEncoding.Instance.Decode( order, ieee );

        return StandardDsaEncoding.Instance.Encode( order, rs[ 0 ], rs[ 1 ] );
    }

    /// <summary>
    /// DER SEQUENCE { INTEGER r, INTEGER s } → IEEE P1363 (r||s)
    /// </summary>
    /// <exception cref="ArgumentException">
    /// <paramref name="der" /> is not a DER-encoded signature with r and s in
    /// range for <paramref name="order" />: the only exception for bad input.
    /// </exception>
    public static byte[] ConvertDerToIeeeP1363( byte[] der, BigInteger order )
    {
        ArgumentNullException.ThrowIfNull( der );

        try
        {
            var rs = StandardDsaEncoding.Instance.Decode( order, der );

            return PlainDsaEncoding.Instance.Encode( order, rs[ 0 ], rs[ 1 ] );
        }
        catch ( Exception ex )
        {
            // Besides ArgumentException, the ASN.1 parser throws InvalidCastException
            // (wrong element types), Asn1ParsingException and IOException (bad
            // lengths, truncation): give callers a single exception to handle
            throw new ArgumentException( "Not a valid DER-encoded ECDSA signature.", nameof( der ), ex );
        }
    }
}
