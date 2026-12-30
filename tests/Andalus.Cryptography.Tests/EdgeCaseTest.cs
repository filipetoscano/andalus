using System.Security.Cryptography;

namespace Andalus.Cryptography.Tests;

/// <summary>
/// Invalid inputs and edge cases across the core library.
/// </summary>
public class EdgeCaseTest
{
    private const KeyType Unknown = (KeyType) 900;


    /// <summary />
    [Fact]
    public void UnknownKeyTypeIsRejected()
    {
        Assert.Throws<NotSupportedException>( () => Unknown.Family() );
        Assert.Throws<NotSupportedException>( () => Unknown.DefaultHashAlgorithm() );
        Assert.Throws<NotSupportedException>( () => Unknown.CurveOrder() );
        Assert.Throws<NotSupportedException>( () => KeyType.Rsa2048.CurveOrder() );
        Assert.Throws<NotSupportedException>( () => KeyPair.CreateKey( Unknown ) );
    }


    /// <summary />
    [Fact]
    public void KeyReferenceEquality()
    {
        KeyReference a = "abc#Rsa2048";

        Assert.False( a.Equals( (KeyReference?) null ) );
        Assert.False( a.Equals( (object) "abc#Rsa2048" ) );
        Assert.False( a.Equals( (KeyReference) "abc#Rsa4096" ) );
        Assert.False( a.Equals( (KeyReference) "abd#Rsa2048" ) );
        Assert.True( a.Equals( (object) (KeyReference) "abc#Rsa2048" ) );
    }


    /// <summary />
    [Fact]
    public async Task MemoryStoreMissingKeyThrows()
    {
        var store = new MemoryKeyStore();

        await Assert.ThrowsAsync<KeyNotFoundException>( () => store.RetrieveAsync( "missing", TestContext.Current.CancellationToken ) );
    }


    /// <summary />
    [Fact]
    public async Task MemoryStoreUpdateKeepsCreationMoment()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new MemoryKeyStore();
        var created = new DateTimeOffset( 2020, 1, 1, 0, 0, 0, TimeSpan.Zero );

        await store.CreateAsync( Record( "k", created, "first" ), ct );
        await store.CreateAsync( Record( "k", DateTimeOffset.UtcNow, "second" ), ct );

        var rec = await store.RetrieveAsync( "k", ct );

        Assert.Equal( "second", rec.Name );
        Assert.Equal( created, rec.MomentCreated );
    }


    /// <summary />
    [Fact]
    public async Task RemovedKeyCannotSign()
    {
        var ct = TestContext.Current.CancellationToken;
        var p = new MemoryCryptoProvider();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "k", KeyType = KeyType.EcdsaP256 }, ct );

        await p.RemoveKeyPairAsync( key, ct );

        await Assert.ThrowsAsync<KeyNotFoundException>( () => p.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.Rsa2048 )]
    public async Task CsrRejectsUnsupportedHash( KeyType keyType )
    {
        var ct = TestContext.Current.CancellationToken;
        var p = new MemoryCryptoProvider();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "k", KeyType = keyType }, ct );

        await Assert.ThrowsAsync<NotSupportedException>( () => CsrSigner.CreateAsync( p, key, new CsrData() { CommonName = "x" }, HashAlgorithmName.MD5, ct ) );
    }


    /// <summary />
    [Fact]
    public async Task FilesystemStoreRoundtrip()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new FilesystemKeyStore( new FilesystemKeyStoreOptions()
        {
            RootDirectory = Path.Combine( Environment.CurrentDirectory, "tests-roundtrip" ),
        } );

        var id = Guid.NewGuid().ToString();
        var created = new DateTimeOffset( 2024, 5, 6, 7, 8, 9, TimeSpan.Zero );

        await store.CreateAsync( Record( id, created, "fs" ), ct );
        var rec = await store.RetrieveAsync( id, ct );

        Assert.Equal( "fs", rec.Name );
        Assert.Equal( KeyType.EcdsaP256, rec.KeyType );
        Assert.Equal( created, rec.MomentCreated );
        Assert.Equal( "v", rec.Tags[ "t" ] );
        Assert.Equal( "PRIVATE", rec.PrivateKeyPem );

        await store.RemoveAsync( id, ct );
        await Assert.ThrowsAnyAsync<IOException>( () => store.RetrieveAsync( id, ct ) );
    }


    /// <summary />
    private static KeypairRecord Record( string id, DateTimeOffset created, string name ) => new()
    {
        KeyId = id,
        KeyType = KeyType.EcdsaP256,
        Name = name,
        PrivateKeyPem = "PRIVATE",
        PublicKeyPem = "PUBLIC",
        MomentCreated = created,
        Tags = new() { [ "t" ] = "v" },
    };
}
