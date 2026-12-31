using Andalus.Cryptography.Internal;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using System.Security.Cryptography;

namespace Andalus.Cryptography.Tests;

/// <summary />
public class KeyWrappingTest
{
    /// <summary />
    private static readonly RSA WrappingKey = RSA.Create( 3072 );


    /// <summary>
    /// Unwraps as a KMS does: [RSA-OAEP-SHA256(AES key)][AES-KWP(material)].
    /// Odd lengths exercise the RFC 5649 padding.
    /// </summary>
    [Theory]
    [InlineData( 1 )]
    [InlineData( 67 )]
    [InlineData( 1218 )]
    public void RsaAesKeyWrapRoundtrip( int length )
    {
        var material = RandomNumberGenerator.GetBytes( length );

        var wrapped = KeyWrapping.RsaAesKeyWrap( material, WrappingKey );

        var size = WrappingKey.KeySize / 8;
        var aesKey = WrappingKey.Decrypt( wrapped[ ..size ], RSAEncryptionPadding.OaepSHA256 );
        Assert.Equal( 32, aesKey.Length );

        var engine = new AesWrapPadEngine();
        engine.Init( false, new KeyParameter( aesKey ) );

        Assert.Equal( material, engine.Unwrap( wrapped, size, wrapped.Length - size ) );
    }


    /// <summary>
    /// Azure Key Vault BYOK encrypts the AES key with RSA-OAEP-SHA1.
    /// </summary>
    [Fact]
    public void RsaAesKeyWrapWithSha1()
    {
        var material = RandomNumberGenerator.GetBytes( 67 );

        var wrapped = KeyWrapping.RsaAesKeyWrap( material, WrappingKey, RSAEncryptionPadding.OaepSHA1 );

        var size = WrappingKey.KeySize / 8;
        Assert.ThrowsAny<CryptographicException>( () => WrappingKey.Decrypt( wrapped[ ..size ], RSAEncryptionPadding.OaepSHA256 ) );

        var engine = new AesWrapPadEngine();
        engine.Init( false, new KeyParameter( WrappingKey.Decrypt( wrapped[ ..size ], RSAEncryptionPadding.OaepSHA1 ) ) );

        Assert.Equal( material, engine.Unwrap( wrapped, size, wrapped.Length - size ) );
    }


    /// <summary />
    [Fact]
    public void RsaAesKeyWrapUsesFreshKey()
    {
        byte[] material = [ 1, 2, 3 ];

        Assert.NotEqual( KeyWrapping.RsaAesKeyWrap( material, WrappingKey ), KeyWrapping.RsaAesKeyWrap( material, WrappingKey ) );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.EcdsaSecp256k1 )]
    [InlineData( KeyType.Rsa2048 )]
    public void ToPkcs8DerAcceptsEveryPemLabel( KeyType keyType )
    {
        var keyPair = KeyPair.CreateKey( keyType );
        var pkcs8 = KeyWrapping.ToPkcs8Der( keyPair );

        // From SEC1 / PKCS#1, as KeyPair.CreateKey produces
        Assert.Equal( keyPair.GetPublicKeyBytes(), PublicKeyOf( keyType, pkcs8 ) );

        // From PKCS#8
        var fromPkcs8 = new KeyPair()
        {
            KeyType = keyType,
            PublicPem = keyPair.PublicPem,
            PrivatePem = PemEncoding.WriteString( "PRIVATE KEY", pkcs8 ),
        };

        Assert.Equal( pkcs8, KeyWrapping.ToPkcs8Der( fromPkcs8 ) );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.Rsa2048 )]
    public void GetMatchingPublicKey( KeyType keyType )
    {
        var keyPair = KeyPair.CreateKey( keyType );

        Assert.Equal( keyPair.GetPublicKeyBytes(), KeyWrapping.GetMatchingPublicKey( keyPair ) );

        var mismatched = new KeyPair()
        {
            KeyType = keyType,
            PublicPem = KeyPair.CreateKey( keyType ).PublicPem,
            PrivatePem = keyPair.PrivatePem,
        };

        Assert.Throws<ArgumentException>( () => KeyWrapping.GetMatchingPublicKey( mismatched ) );
    }


    /// <summary />
    private static byte[] PublicKeyOf( KeyType keyType, byte[] pkcs8 )
    {
        using AsymmetricAlgorithm key = keyType.Family() == KeyFamily.Ecdsa ? ECDsa.Create() : RSA.Create();
        key.ImportPkcs8PrivateKey( pkcs8, out _ );

        return key.ExportSubjectPublicKeyInfo();
    }
}
