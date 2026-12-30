using System.Security.Cryptography;

namespace Andalus.Cryptography.ThalesCadp.Tests;

/// <summary>
/// Against CipherTrust Manager: see <see cref="TestConfig" />.
/// </summary>
public sealed class CadpProviderTest : IDisposable
{
    private readonly ThalesCadpCryptoProvider? _p;


    /// <summary />
    public CadpProviderTest()
    {
        if ( TestConfig.Enabled == true )
            _p = new ThalesCadpCryptoProvider( TestConfig.Options() );
    }


    /// <summary />
    public void Dispose()
    {
        _p?.Dispose();
    }


    /// <summary />
    private ThalesCadpCryptoProvider P => _p!;


    /// <summary />
    [Theory]
    [InlineData( KeyType.Rsa2048, "SHA256" )]
    [InlineData( KeyType.Rsa2048, "SHA512" )]
    [InlineData( KeyType.Rsa3072, "SHA384" )]
    [InlineData( KeyType.Rsa4096, "SHA256" )]
    public async Task Roundtrip( KeyType keyType, string hash )
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var hashAlgorithm = new HashAlgorithmName( hash );
        var name = UniqueName();

        var key = await P.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = name, KeyType = keyType }, ct );

        try
        {
            Assert.Equal( name, key.KeyId );

            using var h = IncrementalHash.CreateHash( hashAlgorithm );
            h.AppendData( [ 1, 2, 3 ] );
            var digest = h.GetHashAndReset();

            var signature = ( await P.SignHashAsync( key, digest, hashAlgorithm, ct ) ).Signature;

            Assert.True( await P.VerifyHashAsync( key, digest, signature, hashAlgorithm, ct ) );

            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo( await P.GetPublicKeyAsync( key, ct ), out _ );
            Assert.True( rsa.VerifyHash( digest, signature, hashAlgorithm, RSASignaturePadding.Pkcs1 ) );

            signature[ 0 ] ^= 1;
            Assert.False( await P.VerifyHashAsync( key, digest, signature, hashAlgorithm, ct ) );
        }
        finally
        {
            await P.RemoveKeyPairAsync( key, ct );
        }

        await Assert.ThrowsAsync<CryptographicException>( () => P.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) );
    }


    /// <summary />
    [Fact]
    public async Task DuplicateKeyNameIsRejected()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var name = UniqueName();

        var key = await P.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = name, KeyType = KeyType.Rsa2048 }, ct );

        try
        {
            await Assert.ThrowsAsync<CryptographicException>( () => P.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = name, KeyType = KeyType.Rsa2048 }, ct ) );
        }
        finally
        {
            await P.RemoveKeyPairAsync( key, ct );
        }
    }


    /// <summary />
    [Fact]
    public async Task EcKeyIsRejected()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;

        await Assert.ThrowsAsync<NotSupportedException>( () => P.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = UniqueName(), KeyType = KeyType.EcdsaP256 }, ct ) );
    }


    /// <summary />
    [Fact]
    public async Task LongKeyNameIsRejected()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;

        await Assert.ThrowsAsync<ArgumentException>( () => P.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = new string( 'k', 257 ), KeyType = KeyType.Rsa2048 }, ct ) );
    }


    /// <summary />
    private static string UniqueName() => $"andalus-test-{Guid.NewGuid():N}";


    /// <summary />
    private static void Skip()
    {
        Assert.SkipUnless( TestConfig.Enabled, "CADP tests are disabled: set CADP_USERNAME and CADP_PASSWORD." );
    }
}
