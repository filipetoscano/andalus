using Azure;
using Azure.Security.KeyVault.Keys;
using System.Security.Cryptography;

namespace Andalus.Cryptography.KeyVault.Tests;

/// <summary>
/// Runs the provider against an in-memory Key Vault which does real
/// cryptography: no Azure subscription needed.
/// </summary>
public class FakeKeyVaultTest
{
    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaSecp256k1, "SHA256" )]
    [InlineData( KeyType.EcdsaP256, "SHA256" )]
    [InlineData( KeyType.EcdsaP384, "SHA384" )]
    [InlineData( KeyType.EcdsaP521, "SHA512" )]
    [InlineData( KeyType.Rsa2048, "SHA256" )]
    [InlineData( KeyType.Rsa2048, "SHA384" )]
    [InlineData( KeyType.Rsa2048, "SHA512" )]
    [InlineData( KeyType.Rsa3072, "SHA256" )]
    [InlineData( KeyType.Rsa4096, "SHA256" )]
    public async Task CreateSignVerify( KeyType keyType, string hash )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();
        var han = new HashAlgorithmName( hash );
        var expiry = new DateTimeOffset( 2030, 1, 1, 0, 0, 0, TimeSpan.Zero );

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "key-name",
            KeyType = keyType,
            HashAlgorithm = han,
            HardwareProtected = true,
            MomentExpiry = expiry,
            Tags = { [ "env" ] = "test" },
        }, ct );

        Assert.Equal( keyType, key.KeyType );
        Assert.StartsWith( "https://fake.vault.azure.net/keys/key-name/", key.KeyId );

        if ( keyType.Family() == KeyFamily.Ecdsa )
        {
            var request = Assert.Single( kv.EcRequests );
            Assert.Equal( ExpectedCurve( keyType ), request.CurveName );
            Assert.True( request.HardwareProtected );
            Assert.True( request.Enabled );
            Assert.False( request.Exportable );
            Assert.Equal( expiry, request.ExpiresOn );
            Assert.Equal( "test", request.Tags[ "env" ] );
        }
        else
        {
            var request = Assert.Single( kv.RsaRequests );
            Assert.Equal( ExpectedKeySize( keyType ), request.KeySize );
            Assert.True( request.HardwareProtected );
            Assert.Equal( expiry, request.ExpiresOn );
            Assert.Equal( "test", request.Tags[ "env" ] );
        }

        await AssertSignVerifyAsync( p, key, han, await p.GetPublicKeyAsync( key, ct ), ct );
    }


    /// <summary>
    /// A new client takes one more request, to get the key: signing again must not
    /// need one.
    /// </summary>
    [Fact]
    public async Task SigningAgainReusesClient()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();
        var hash = SHA256.HashData( "data"u8 );

        var key1 = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "one", KeyType = KeyType.EcdsaP256 }, ct );
        var key2 = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "two", KeyType = KeyType.EcdsaP256 }, ct );

        foreach ( var key in new[] { key1, key2, key1, key2, key1 } )
        {
            var signature = ( await p.SignHashAsync( key, hash, HashAlgorithmName.SHA256, ct ) ).Signature;

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo( await p.GetPublicKeyAsync( key, ct ), out _ );
            Assert.True( ecdsa.VerifyHash( hash, signature, DSASignatureFormat.Rfc3279DerSequence ) );
        }

        Assert.Equal( 2, kv.ClientsCreated );

        // A removed key's client is not kept
        await p.RemoveKeyPairAsync( key1, ct );
        await Assert.ThrowsAsync<RequestFailedException>( () => p.SignHashAsync( key1, hash, HashAlgorithmName.SHA256, ct ) );
    }


    /// <summary>
    /// Key pairs as KeyPair.CreateKey makes them (SEC1 / PKCS#1 private keys),
    /// and as PKCS#8: all must import.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP256, false )]
    [InlineData( KeyType.EcdsaP384, false )]
    [InlineData( KeyType.EcdsaP521, false )]
    [InlineData( KeyType.EcdsaSecp256k1, false )]
    [InlineData( KeyType.Rsa2048, false )]
    [InlineData( KeyType.EcdsaP256, true )]
    [InlineData( KeyType.Rsa2048, true )]
    public async Task ImportSignVerify( KeyType keyType, bool pkcs8 )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();
        var keyPair = KeyPair.CreateKey( keyType );

        if ( pkcs8 == true )
            keyPair = ToPkcs8( keyPair );

        var key = await p.ImportKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "imported",
            KeyType = keyType,
            Exportable = true,
            Tags = { [ "origin" ] = "import" },
        }, keyPair, ct );

        var request = Assert.Single( kv.ImportRequests );
        Assert.Equal( "imported", request.Name );
        Assert.NotNull( request.Key.D );
        Assert.True( request.Properties.Enabled );
        Assert.True( request.Properties.Exportable );
        Assert.Equal( "import", request.Properties.Tags[ "origin" ] );

        // Key Vault holds the imported key: its public key is the key pair's
        Assert.Equal( keyPair.GetPublicKeyBytes(), await p.GetPublicKeyAsync( key, ct ) );

        await AssertSignVerifyAsync( p, key, keyType.DefaultHashAlgorithm(), keyPair.GetPublicKeyBytes(), ct );
    }


    /// <summary>
    /// A key pair whose curve or size is not the declared key type's is
    /// rejected before reaching Key Vault: signing with it would always fail.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP384, KeyType.EcdsaP256 )]
    [InlineData( KeyType.EcdsaP256, KeyType.EcdsaSecp256k1 )]
    [InlineData( KeyType.EcdsaSecp256k1, KeyType.EcdsaP256 )]
    [InlineData( KeyType.EcdsaP521, KeyType.EcdsaP384 )]
    [InlineData( KeyType.Rsa3072, KeyType.Rsa2048 )]
    [InlineData( KeyType.Rsa2048, KeyType.Rsa4096 )]
    public async Task ImportRejectsKeyOfOtherType( KeyType actual, KeyType declared )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();
        var keyPair = KeyPair.CreateKey( actual );

        var ex = await Assert.ThrowsAsync<ArgumentException>( () => p.ImportKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "mismatch",
            KeyType = declared,
        }, keyPair, ct ) );

        Assert.Equal( "keyPair", ex.ParamName );
        Assert.Empty( kv.ImportRequests );
    }


    /// <summary>
    /// Verification answers false for a signature which is not valid DER; it
    /// does not throw.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP256, 0 )]
    [InlineData( KeyType.EcdsaP256, 10 )]
    [InlineData( KeyType.EcdsaP256, 72 )]
    [InlineData( KeyType.EcdsaP384, 104 )]
    [InlineData( KeyType.EcdsaP521, 139 )]
    public async Task MalformedEcdsaSignatureIsNotValid( KeyType keyType, int length )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, _) = Create();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "ec", KeyType = keyType }, ct );
        var han = keyType.DefaultHashAlgorithm();

        var garbage = new byte[ length ];
        Random.Shared.NextBytes( garbage );

        // Not a DER SEQUENCE, whatever the random bytes
        if ( length > 0 )
            garbage[ 0 ] = 0x04;

        Assert.False( await p.VerifyHashAsync( key, HashData( han, [ 1 ] ), garbage, han, ct ) );
    }


    /// <summary>
    /// Malformed signatures shaped like DER, which the ASN.1 parser rejects
    /// with other exceptions than ArgumentException.
    /// </summary>
    [Theory]
    [InlineData( "3006800101020101" )]                // SEQUENCE { [0] 01, INTEGER 1 }: wrong element type
    [InlineData( "300602010104010102" )]              // SEQUENCE { INTEGER, OCTET STRING }
    [InlineData( "3000" )]                            // empty SEQUENCE
    [InlineData( "3003020101" )]                      // r only
    [InlineData( "3009020101020101020101" )]          // three INTEGERs
    [InlineData( "30450220" )]                        // truncated
    [InlineData( "3084FFFFFFFF020101020101" )]        // length larger than the input
    [InlineData( "3089FFFFFFFFFFFFFFFFFF" )]          // length longer than 31 bits
    [InlineData( "3006020100020101" )]                // r = 0
    [InlineData( "30060201FF020101" )]                // r negative
    [InlineData( "30080201010201010000" )]            // trailing bytes
    public async Task MalformedDerSignatureIsNotValid( string hex )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, _) = Create();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "ec", KeyType = KeyType.EcdsaP256 }, ct );

        Assert.False( await p.VerifyHashAsync( key, SHA256.HashData( [ 1 ] ), Convert.FromHexString( hex ), HashAlgorithmName.SHA256, ct ) );
    }


    /// <summary>
    /// A DER signature whose r or s is too large for the curve is not valid.
    /// </summary>
    [Fact]
    public async Task OutOfRangeEcdsaSignatureIsNotValid()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, _) = Create();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "ec", KeyType = KeyType.EcdsaP256 }, ct );

        // SEQUENCE { INTEGER r (40 bytes), INTEGER s = 1 }: r is larger than the curve order
        var r = new byte[ 40 ];
        Array.Fill( r, (byte) 0x7F );
        byte[] der = [ 0x30, 2 + 40 + 3, 0x02, 40, .. r, 0x02, 0x01, 0x01 ];

        Assert.False( await p.VerifyHashAsync( key, SHA256.HashData( [ 1 ] ), der, HashAlgorithmName.SHA256, ct ) );
    }


    /// <summary>
    /// A key reference with a version uses that version, not the latest.
    /// </summary>
    [Fact]
    public async Task SignsWithReferencedVersion()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, _) = Create();
        var options = new KeyCreationOptions() { KeyName = "rotated", KeyType = KeyType.EcdsaP256 };

        var v1 = await p.CreateKeyPairAsync( options, ct );
        var v2 = await p.CreateKeyPairAsync( options, ct );
        Assert.NotEqual( v1.KeyId, v2.KeyId );

        var digest = SHA256.HashData( [ 1 ] );
        var signed = await p.SignHashAsync( v1, digest, HashAlgorithmName.SHA256, ct );

        Assert.Equal( v1.ToKeyVaultIdentifier().Version, signed.KeyVersion );
        Assert.True( await p.VerifyHashAsync( v1, digest, signed.Signature, HashAlgorithmName.SHA256, ct ) );
        Assert.False( await p.VerifyHashAsync( v2, digest, signed.Signature, HashAlgorithmName.SHA256, ct ) );
    }


    /// <summary />
    [Fact]
    public async Task RemovedKeyCannotBeUsed()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "gone", KeyType = KeyType.EcdsaP256 }, ct );

        var removed = await p.RemoveKeyPairAsync( key, ct );
        await removed.CompleteAsync!;

        Assert.Equal( "gone", Assert.Single( kv.Deleted ) );

        var ex = await Assert.ThrowsAsync<RequestFailedException>( () => p.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) );
        Assert.Equal( 404, ex.Status );
        await Assert.ThrowsAsync<RequestFailedException>( () => p.GetPublicKeyAsync( key, ct ) );
        await Assert.ThrowsAsync<RequestFailedException>( () => p.RemoveKeyPairAsync( key, ct ) );
    }


    /// <summary>
    /// Waiting for the deletion to complete honours the caller's cancellation.
    /// </summary>
    [Fact]
    public async Task RemoveCompletionHonoursCancellation()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "slow", KeyType = KeyType.EcdsaP256 }, ct );
        kv.HoldDeletion = true;

        using var cts = CancellationTokenSource.CreateLinkedTokenSource( ct );
        var removed = await p.RemoveKeyPairAsync( key, cts.Token );

        cts.Cancel();

        // Without the token, the wait would never end: time out instead of hanging
        await Assert.ThrowsAnyAsync<OperationCanceledException>( () => removed.CompleteAsync!.WaitAsync( TimeSpan.FromSeconds( 10 ), ct ) );
    }


    /// <summary>
    /// ES* algorithms pair the curve with a hash: another hash is rejected
    /// before calling Key Vault.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP256, "SHA384" )]
    [InlineData( KeyType.EcdsaP384, "SHA256" )]
    public async Task EcdsaRejectsOtherHash( KeyType keyType, string hash )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, _) = Create();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "ec", KeyType = keyType }, ct );
        var han = new HashAlgorithmName( hash );
        var digest = HashData( han, [ 1 ] );

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>( () => p.SignHashAsync( key, digest, han, ct ) );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>( () => p.VerifyHashAsync( key, digest, new byte[ 8 ], han, ct ) );
    }


    /// <summary />
    [Fact]
    public async Task RsaRejectsUnsupportedHash()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, _) = Create();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "rsa", KeyType = KeyType.Rsa2048 }, ct );

        await Assert.ThrowsAsync<NotSupportedException>( () => p.SignHashAsync( key, new byte[ 20 ], HashAlgorithmName.SHA1, ct ) );
        await Assert.ThrowsAsync<NotSupportedException>( () => p.VerifyHashAsync( key, new byte[ 20 ], new byte[ 256 ], HashAlgorithmName.SHA1, ct ) );
    }


    /// <summary />
    [Fact]
    public async Task UnsupportedKeyTypeIsRejected()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();

        await Assert.ThrowsAnyAsync<Exception>( () => p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "x", KeyType = (KeyType) 999 }, ct ) );

        Assert.Empty( kv.EcRequests );
        Assert.Empty( kv.RsaRequests );
    }


    /// <summary />
    private static (KeyVaultCryptoProvider Provider, FakeKeyClient KeyVault) Create()
    {
        var kv = new FakeKeyClient();
        return (new KeyVaultCryptoProvider( kv ), kv);
    }


    /// <summary>
    /// Signs through the provider; checks the signature with the provider, and
    /// locally against <paramref name="spki" />; checks a tampered one fails.
    /// </summary>
    private static async Task AssertSignVerifyAsync( ICryptoProvider p, KeyReference key, HashAlgorithmName han, byte[] spki, CancellationToken ct )
    {
        var digest = HashData( han, [ 1, 2, 3 ] );
        var signature = ( await p.SignHashAsync( key, digest, han, ct ) ).Signature;

        Assert.True( await p.VerifyHashAsync( key, digest, signature, han, ct ) );

        if ( key.KeyType.Family() == KeyFamily.Ecdsa )
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo( spki, out _ );

            // The provider returns DER, whatever Key Vault returns
            Assert.True( ecdsa.VerifyHash( digest, signature, DSASignatureFormat.Rfc3279DerSequence ) );
        }
        else
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo( spki, out _ );

            Assert.True( rsa.VerifyHash( digest, signature, han, RSASignaturePadding.Pkcs1 ) );
        }

        var tampered = (byte[]) digest.Clone();
        tampered[ 0 ] ^= 0xFF;

        Assert.False( await p.VerifyHashAsync( key, tampered, signature, han, ct ) );
    }


    /// <summary />
    private static KeyPair ToPkcs8( KeyPair keyPair )
    {
        using AsymmetricAlgorithm alg = keyPair.KeyType.Family() == KeyFamily.Ecdsa ? ECDsa.Create() : RSA.Create();
        alg.ImportFromPem( keyPair.PrivatePem );

        return new KeyPair()
        {
            KeyType = keyPair.KeyType,
            PublicPem = keyPair.PublicPem,
            PrivatePem = alg.ExportPkcs8PrivateKeyPem(),
        };
    }


    /// <summary />
    private static byte[] HashData( HashAlgorithmName han, byte[] data ) => han.Name switch
    {
        "SHA256" => SHA256.HashData( data ),
        "SHA384" => SHA384.HashData( data ),
        "SHA512" => SHA512.HashData( data ),
        _ => throw new NotSupportedException(),
    };


    /// <summary />
    private static KeyCurveName ExpectedCurve( KeyType keyType ) => keyType switch
    {
        KeyType.EcdsaP256 => KeyCurveName.P256,
        KeyType.EcdsaP384 => KeyCurveName.P384,
        KeyType.EcdsaP521 => KeyCurveName.P521,
        _ => KeyCurveName.P256K,
    };


    /// <summary />
    private static int ExpectedKeySize( KeyType keyType ) => keyType switch
    {
        KeyType.Rsa2048 => 2048,
        KeyType.Rsa3072 => 3072,
        _ => 4096,
    };
}
