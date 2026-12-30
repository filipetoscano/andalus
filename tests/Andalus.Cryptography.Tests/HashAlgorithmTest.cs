using Andalus.Cryptography.Internal;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Security;
using System.Security.Cryptography;

namespace Andalus.Cryptography.Tests;

/// <summary />
public class HashAlgorithmTest
{
    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaSecp256k1, "SHA256" )]
    [InlineData( KeyType.EcdsaP256, "SHA256" )]
    [InlineData( KeyType.EcdsaP384, "SHA384" )]
    [InlineData( KeyType.EcdsaP521, "SHA512" )]
    [InlineData( KeyType.Rsa2048, "SHA256" )]
    [InlineData( KeyType.Rsa3072, "SHA256" )]
    [InlineData( KeyType.Rsa4096, "SHA256" )]
    public void DefaultHashAlgorithm( KeyType keyType, string expected )
    {
        Assert.Equal( expected, keyType.DefaultHashAlgorithm().Name );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.Rsa2048, null, "1.2.840.113549.1.1.11" )]
    [InlineData( KeyType.Rsa3072, null, "1.2.840.113549.1.1.11" )]
    [InlineData( KeyType.Rsa4096, null, "1.2.840.113549.1.1.11" )]
    [InlineData( KeyType.Rsa2048, "SHA384", "1.2.840.113549.1.1.12" )]
    [InlineData( KeyType.Rsa2048, "SHA512", "1.2.840.113549.1.1.13" )]
    [InlineData( KeyType.Rsa4096, "SHA512", "1.2.840.113549.1.1.13" )]
    [InlineData( KeyType.EcdsaP256, "SHA384", "1.2.840.10045.4.3.3" )]
    public async Task CsrAndCertificateUseChosenHash( KeyType keyType, string? hash, string expectedOid )
    {
        var ct = TestContext.Current.CancellationToken;
        var p = new MemoryCryptoProvider();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = nameof( CsrAndCertificateUseChosenHash ),
            KeyType = keyType,
        }, ct );

        HashAlgorithmName? han = hash is null ? null : new HashAlgorithmName( hash );

        var csr = await CsrSigner.CreateAsync( p, key, new CsrData() { CommonName = "Hash" }, han, ct );

        Assert.Equal( expectedOid, csr.SignatureAlgorithm.Algorithm.Id );
        Assert.True( csr.Verify() );

        var cert = await X509.SelfSignAsync( p, key, csr, hashAlgorithm: han, cancellationToken: ct );

        Assert.Equal( expectedOid, cert.SigAlgOid );
        cert.Verify( cert.GetPublicKey() );
    }


    /// <summary />
    [Fact]
    public async Task ResolveHonoursProviderRequiredHash()
    {
        var ct = TestContext.Current.CancellationToken;
        ICryptoProvider p = new BoundHashProvider();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = nameof( ResolveHonoursProviderRequiredHash ),
            KeyType = KeyType.Rsa2048,
        }, ct );

        Assert.Equal( HashAlgorithmName.SHA512, await p.ResolveHashAlgorithmAsync( key, cancellationToken: ct ) );
        Assert.Equal( HashAlgorithmName.SHA512, await p.ResolveHashAlgorithmAsync( key, HashAlgorithmName.SHA512, ct ) );
        await Assert.ThrowsAsync<ArgumentException>( async () => await p.ResolveHashAlgorithmAsync( key, HashAlgorithmName.SHA256, ct ) );

        var csr = await CsrSigner.CreateAsync( p, key, new CsrData() { CommonName = "Bound" }, cancellationToken: ct );
        Assert.Equal( PkcsObjectIdentifiers.Sha512WithRsaEncryption.Id, csr.SignatureAlgorithm.Algorithm.Id );
    }


    /// <summary />
    [Fact]
    public async Task ResolveDefaultsWhenProviderHasNoRequirement()
    {
        var ct = TestContext.Current.CancellationToken;
        ICryptoProvider p = new MemoryCryptoProvider();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = nameof( ResolveDefaultsWhenProviderHasNoRequirement ),
            KeyType = KeyType.Rsa3072,
        }, ct );

        Assert.Null( await p.GetRequiredHashAlgorithmAsync( key, ct ) );
        Assert.Equal( HashAlgorithmName.SHA256, await p.ResolveHashAlgorithmAsync( key, cancellationToken: ct ) );
        Assert.Equal( HashAlgorithmName.SHA384, await p.ResolveHashAlgorithmAsync( key, HashAlgorithmName.SHA384, ct ) );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.Rsa4096, null, "SHA256" )]
    [InlineData( KeyType.Rsa4096, "SHA512", "SHA512" )]
    [InlineData( KeyType.EcdsaP384, null, "SHA384" )]
    [InlineData( KeyType.EcdsaP256, "SHA384", "SHA384" )]
    public void CreationOptionsResolveHashAlgorithm( KeyType keyType, string? hash, string expected )
    {
        var options = new KeyCreationOptions()
        {
            KeyName = "Options",
            KeyType = keyType,
            HashAlgorithm = hash is null ? null : new HashAlgorithmName( hash ),
        };

        Assert.Equal( expected, options.ResolveHashAlgorithm().Name );
    }


    /// <summary />
    [Theory]
    [InlineData( "MD5" )]
    [InlineData( "SHA1" )]
    [InlineData( "SHA3_256" )]
    public async Task CreationRejectsUnsupportedHash( string hash )
    {
        var options = new KeyCreationOptions()
        {
            KeyName = nameof( CreationRejectsUnsupportedHash ),
            KeyType = KeyType.Rsa2048,
            HashAlgorithm = new HashAlgorithmName( hash ),
        };

        Assert.Throws<NotSupportedException>( () => options.ResolveHashAlgorithm() );

        var p = new MemoryCryptoProvider();
        await Assert.ThrowsAsync<NotSupportedException>( () => p.CreateKeyPairAsync( options, TestContext.Current.CancellationToken ) );
    }


    /// <summary />
    [Theory]
    [InlineData( "SHA256" )]
    [InlineData( "SHA384" )]
    [InlineData( "SHA512" )]
    public void DigestInfoMatchesDerEncoding( string name )
    {
        var han = new HashAlgorithmName( name );
        var hash = HashUtils.HashData( han, [ 1, 2, 3 ] );

        var oid = name switch
        {
            "SHA256" => NistObjectIdentifiers.IdSha256,
            "SHA384" => NistObjectIdentifiers.IdSha384,
            _ => NistObjectIdentifiers.IdSha512,
        };

        var expected = new Org.BouncyCastle.Asn1.X509.DigestInfo( new AlgorithmIdentifier( oid, DerNull.Instance ), hash ).GetDerEncoded();

        Assert.Equal( expected, Internal.DigestInfo.Encode( han, hash ) );
    }


    /// <summary>
    /// PKCS#1 v1.5 padding applied to the DigestInfo (what PKCS#11 CKM_RSA_PKCS
    /// does) must produce the standard RSA signature for every hash.
    /// </summary>
    [Theory]
    [InlineData( "SHA256" )]
    [InlineData( "SHA384" )]
    [InlineData( "SHA512" )]
    public void RawPkcs1OverDigestInfoIsStandardSignature( string name )
    {
        var han = new HashAlgorithmName( name );
        var hash = HashUtils.HashData( han, [ 4, 5, 6 ] );

        using var rsa = RSA.Create( 2048 );
        var expected = rsa.SignHash( hash, han, RSASignaturePadding.Pkcs1 );

        var engine = new Pkcs1Encoding( new RsaBlindedEngine() );
        engine.Init( true, DotNetUtilities.GetRsaKeyPair( rsa.ExportParameters( true ) ).Private );

        var input = Internal.DigestInfo.Encode( han, hash );
        var actual = engine.ProcessBlock( input, 0, input.Length );

        Assert.Equal( expected, actual );
    }


    /// <summary />
    [Fact]
    public void DigestInfoRejectsBadInput()
    {
        Assert.Throws<ArgumentException>( () => Internal.DigestInfo.Encode( HashAlgorithmName.SHA384, new byte[ 32 ] ) );
        Assert.Throws<NotSupportedException>( () => Internal.DigestInfo.Encode( HashAlgorithmName.MD5, new byte[ 16 ] ) );
    }


    /// <summary>
    /// Provider which binds every key to SHA-512, as Google KMS does.
    /// </summary>
    private sealed class BoundHashProvider : MemoryCryptoProvider, ICryptoProvider
    {
        public ValueTask<HashAlgorithmName?> GetRequiredHashAlgorithmAsync( KeyReference key, CancellationToken cancellationToken = default )
            => ValueTask.FromResult<HashAlgorithmName?>( HashAlgorithmName.SHA512 );
    }
}
