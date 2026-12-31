using Azure.Security.KeyVault.Keys;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using KvKeyType = Azure.Security.KeyVault.Keys.KeyType;

namespace Andalus.Cryptography.KeyVault.Tests;

/// <summary>
/// "Bring Your Own Key" imports through a Key Exchange Key, against the fake
/// Key Vault, which unwraps the transfer blob as the BYOK specification says.
/// </summary>
public class ByokTest
{
    private const string Kek = "andalus-kek";


    /// <summary>
    /// The private key never leaves in plaintext, and the imported key is
    /// HSM-protected even when not asked for.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.EcdsaP384 )]
    [InlineData( KeyType.EcdsaP521 )]
    [InlineData( KeyType.EcdsaSecp256k1 )]
    [InlineData( KeyType.Rsa2048 )]
    [InlineData( KeyType.Rsa3072 )]
    public async Task ImportSignVerify( KeyType keyType )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();
        kv.AddKeyExchangeKey( Kek );
        var keyPair = KeyPair.CreateKey( keyType );

        var key = await p.ImportKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "imported",
            KeyType = keyType,
            HardwareProtected = false,
            Tags = { [ "origin" ] = "byok" },
        }, keyPair, ct );

        var request = Assert.Single( kv.ImportRequests );
        Assert.True( request.HardwareProtected );
        Assert.Null( request.Key.D );
        Assert.Null( request.Key.P );
        Assert.NotNull( request.Key.T );
        Assert.Equal( keyType.Family() == KeyFamily.Ecdsa ? KvKeyType.EcHsm : KvKeyType.RsaHsm, request.Key.KeyType );
        Assert.Equal( [ KeyOperation.Sign, KeyOperation.Verify ], request.Key.KeyOps );
        Assert.Equal( "byok", request.Properties.Tags[ "origin" ] );

        Assert.Equal( keyPair.GetPublicKeyBytes(), await p.GetPublicKeyAsync( key, ct ) );

        var han = keyType.DefaultHashAlgorithm();
        var digest = han == HashAlgorithmName.SHA256 ? SHA256.HashData( [ 1, 2, 3 ] ) : han == HashAlgorithmName.SHA384 ? SHA384.HashData( [ 1, 2, 3 ] ) : SHA512.HashData( [ 1, 2, 3 ] );
        var signature = ( await p.SignHashAsync( key, digest, han, ct ) ).Signature;

        Assert.True( await p.VerifyHashAsync( key, digest, signature, han, ct ) );
    }


    /// <summary>
    /// The blob follows the BYOK specification, and names the latest version
    /// of the Key Exchange Key.
    /// </summary>
    [Fact]
    public async Task TransferBlobNamesLatestKekVersion()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();
        kv.AddKeyExchangeKey( Kek );
        var latest = kv.AddKeyExchangeKey( Kek );

        await p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imported", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct );

        using var blob = JsonDocument.Parse( Assert.Single( kv.ImportRequests ).Key.T );
        var root = blob.RootElement;
        var header = root.GetProperty( "header" );

        Assert.Equal( "1.0.0", root.GetProperty( "schema_version" ).GetString() );
        Assert.Equal( latest.Id.ToString(), header.GetProperty( "kid" ).GetString() );
        Assert.Equal( "dir", header.GetProperty( "alg" ).GetString() );
        Assert.Equal( "CKM_RSA_AES_KEY_WRAP", header.GetProperty( "enc" ).GetString() );

        // RSA-OAEP block of the 3072-bit KEK, then the AES-wrapped key material
        Assert.True( Base64Url.DecodeFromChars( root.GetProperty( "ciphertext" ).GetString() ).Length > 384 );
    }


    /// <summary>
    /// A missing Key Exchange Key fails the import: it is never created, and
    /// the key is not sent in plaintext instead.
    /// </summary>
    [Fact]
    public async Task MissingKekIsNotCreated()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imported", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        Assert.Contains( Kek, ex.Message );
        Assert.Empty( kv.RsaRequests );
        Assert.Empty( kv.ImportRequests );
    }


    /// <summary />
    [Theory]
    [InlineData( "software" )]
    [InlineData( "sign" )]
    [InlineData( "import-and-unwrap" )]
    [InlineData( "disabled" )]
    [InlineData( "expired" )]
    public async Task UnusableKekIsRejected( string problem )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();

        _ = problem switch
        {
            "software" => kv.AddKeyExchangeKey( Kek, hsm: false ),
            "sign" => kv.AddKeyExchangeKey( Kek, operations: [ KeyOperation.Sign, KeyOperation.Verify ] ),
            "import-and-unwrap" => kv.AddKeyExchangeKey( Kek, operations: [ KeyOperation.Import, KeyOperation.UnwrapKey ] ),
            "disabled" => kv.AddKeyExchangeKey( Kek, enabled: false ),
            _ => kv.AddKeyExchangeKey( Kek, expiresOn: DateTimeOffset.UtcNow.AddMinutes( -1 ) ),
        };

        await Assert.ThrowsAsync<InvalidOperationException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imported", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        Assert.Empty( kv.ImportRequests );
    }


    /// <summary />
    [Fact]
    public async Task MismatchedKeyPairIsRejected()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();
        kv.AddKeyExchangeKey( Kek );

        var keyPair = new KeyPair()
        {
            KeyType = KeyType.EcdsaP256,
            PrivatePem = KeyPair.CreateKey( KeyType.EcdsaP256 ).PrivatePem,
            PublicPem = KeyPair.CreateKey( KeyType.EcdsaP256 ).PublicPem,
        };

        await Assert.ThrowsAsync<ArgumentException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imported", KeyType = KeyType.EcdsaP256 }, keyPair, ct ) );

        Assert.Empty( kv.ImportRequests );
    }


    /// <summary>
    /// The key which Key Vault holds after the import must be the one sent.
    /// </summary>
    [Fact]
    public async Task ImportThrowsWhenPublicKeyDiffers()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kv) = Create();
        kv.AddKeyExchangeKey( Kek );
        kv.ServeOtherKey = true;

        var ex = await Assert.ThrowsAsync<CryptographicException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imported", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        Assert.Contains( "does not match the key pair", ex.Message );
        Assert.Contains( "/keys/imported/", ex.Message );
        Assert.Single( kv.ImportRequests );
    }


    /// <summary />
    private static (KeyVaultCryptoProvider Provider, FakeKeyClient KeyVault) Create()
    {
        var kv = new FakeKeyClient();
        return (new KeyVaultCryptoProvider( kv, Kek ), kv);
    }
}
