using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Andalus.Cryptography.Pkcs11.Tests;

/// <summary>
/// Rebuilding SubjectPublicKeyInfo from PKCS#11 attributes, for tokens which
/// do not support CKA_PUBLIC_KEY_INFO. Needs no token.
/// </summary>
public class PublicKeyTest
{
    /// <summary />
    public static TheoryData<KeyType> Curves => new() { KeyType.EcdsaP256, KeyType.EcdsaP384, KeyType.EcdsaP521, KeyType.EcdsaSecp256k1 };


    /// <summary>
    /// CKA_EC_POINT as PKCS#11 specifies it: a DER OCTET STRING (long-form
    /// length for P-521), and as some tokens return it: the raw point.
    /// </summary>
    [Theory]
    [MemberData( nameof( Curves ) )]
    public void EcPublicKeyFromWrappedOrRawPoint( KeyType keyType )
    {
        using var ecdsa = ECDsa.Create( Curve( keyType ) );
        var raw = RawPoint( ecdsa );
        var ecParams = Pkcs11CryptoProvider.MapEcParams( keyType );

        Assert.Equal( ecdsa.ExportSubjectPublicKeyInfo(), Pkcs11CryptoProvider.BuildEcSubjectPublicKeyInfo( ecParams, Wrap( raw ) ) );
        Assert.Equal( ecdsa.ExportSubjectPublicKeyInfo(), Pkcs11CryptoProvider.BuildEcSubjectPublicKeyInfo( ecParams, raw ) );
    }


    /// <summary>
    /// A raw P-256 point whose second byte is 0x3F looks like a DER OCTET STRING
    /// header (tag 0x04, length 63 = 65 - 2): it must still decode as raw.
    /// </summary>
    [Fact]
    public void RawPointWhichLooksDerWrapped()
    {
        ECDsa? ecdsa = null;

        for ( var i = 0; i < 20_000 && ecdsa == null; i++ )
        {
            var candidate = ECDsa.Create( ECCurve.NamedCurves.nistP256 );

            if ( RawPoint( candidate )[ 1 ] == 0x3F )
                ecdsa = candidate;
            else
                candidate.Dispose();
        }

        Assert.NotNull( ecdsa );

        using ( ecdsa )
        {
            var raw = RawPoint( ecdsa );

            Assert.Equal( raw, Pkcs11CryptoProvider.DecodeEcPoint( raw, 32 ) );
            Assert.Equal( ecdsa.ExportSubjectPublicKeyInfo(), Pkcs11CryptoProvider.BuildEcSubjectPublicKeyInfo( Pkcs11CryptoProvider.MapEcParams( KeyType.EcdsaP256 ), raw ) );
        }
    }


    /// <summary />
    [Fact]
    public void InvalidEcPointIsRejected()
    {
        using var ecdsa = ECDsa.Create( ECCurve.NamedCurves.nistP256 );
        var raw = RawPoint( ecdsa );

        // Compressed point (02/03 || x), raw or wrapped
        var compressed = new byte[ 33 ];
        compressed[ 0 ] = 0x02;
        raw[ 1..33 ].CopyTo( compressed, 1 );

        Assert.Throws<CryptographicException>( () => Pkcs11CryptoProvider.DecodeEcPoint( compressed, 32 ) );
        Assert.Throws<CryptographicException>( () => Pkcs11CryptoProvider.DecodeEcPoint( Wrap( compressed ), 32 ) );

        // Point for another curve, garbage, and trailing bytes after the OCTET STRING
        Assert.Throws<CryptographicException>( () => Pkcs11CryptoProvider.DecodeEcPoint( Wrap( raw ), 48 ) );
        Assert.Throws<CryptographicException>( () => Pkcs11CryptoProvider.DecodeEcPoint( [ 0x30, 0x01, 0x00 ], 32 ) );
        Assert.Throws<CryptographicException>( () => Pkcs11CryptoProvider.DecodeEcPoint( [ .. Wrap( raw ), 0x00 ], 32 ) );
    }


    /// <summary />
    [Fact]
    public void UnknownCurveIsRejected()
    {
        // 1.2.840.10045.3.1.1 (P-192)
        byte[] p192 = [ 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x01 ];

        Assert.Throws<NotSupportedException>( () => Pkcs11CryptoProvider.MapOidToCurve( p192 ) );
        Assert.Throws<NotSupportedException>( () => Pkcs11CryptoProvider.MapEcParams( KeyType.Rsa2048 ) );
    }


    /// <summary />
    [Theory]
    [MemberData( nameof( Curves ) )]
    public void EcParamsMatchCurve( KeyType keyType )
    {
        var (curve, fieldSize) = Pkcs11CryptoProvider.MapOidToCurve( Pkcs11CryptoProvider.MapEcParams( keyType ) );

        using var ecdsa = ECDsa.Create( curve );
        Assert.Equal( fieldSize, ( ecdsa.KeySize + 7 ) / 8 );
        Assert.Equal( Curve( keyType ).Oid.Value, ecdsa.ExportParameters( false ).Curve.Oid.Value );
    }


    /// <summary />
    [Theory]
    [InlineData( 2048 )]
    [InlineData( 3072 )]
    public void RsaPublicKeyFromModulusAndExponent( int size )
    {
        using var rsa = RSA.Create( size );
        var p = rsa.ExportParameters( false );

        Assert.Equal( rsa.ExportSubjectPublicKeyInfo(), Pkcs11CryptoProvider.BuildRsaSubjectPublicKeyInfo( p.Modulus!, p.Exponent! ) );
    }


    /// <summary />
    [Theory]
    [InlineData( "00", new byte[] { 0x00 } )]
    [InlineData( "A1b2", new byte[] { 0xA1, 0xB2 } )]
    public void KeyIdIsHexCkaId( string keyId, byte[] expected )
    {
        Assert.Equal( expected, Pkcs11CryptoProvider.ParseKeyId( keyId ) );
    }


    /// <summary />
    [Theory]
    [InlineData( "" )]
    [InlineData( "abc" )]
    [InlineData( "zz" )]
    [InlineData( "0x12" )]
    [InlineData( "12 34" )]
    public void InvalidKeyIdIsRejected( string keyId )
    {
        Assert.Throws<ArgumentException>( () => Pkcs11CryptoProvider.ParseKeyId( keyId ) );
    }


    /// <summary />
    private static ECCurve Curve( KeyType keyType ) => keyType switch
    {
        KeyType.EcdsaP256 => ECCurve.NamedCurves.nistP256,
        KeyType.EcdsaP384 => ECCurve.NamedCurves.nistP384,
        KeyType.EcdsaP521 => ECCurve.NamedCurves.nistP521,
        _ => ECCurve.CreateFromValue( "1.3.132.0.10" ),
    };


    /// <summary />
    private static byte[] RawPoint( ECDsa ecdsa )
    {
        var q = ecdsa.ExportParameters( false ).Q;
        return [ 0x04, .. q.X!, .. q.Y! ];
    }


    /// <summary />
    private static byte[] Wrap( byte[] point )
    {
        var writer = new AsnWriter( AsnEncodingRules.DER );
        writer.WriteOctetString( point );
        return writer.Encode();
    }
}
