using Andalus.Cryptography.Pkcs11;
using BouncyHsm.Client;
using System.Security.Cryptography;

namespace Andalus.Cryptography.BouncyHsm.Tests;

/// <summary>
/// Pkcs11CryptoProvider behaviour against a real token: concurrency, lifetime,
/// lookups and removal, including objects created outside the library.
/// </summary>
public class Pkcs11ProviderTest
{
    private readonly BouncyHsmFixture _f;


    /// <summary />
    public Pkcs11ProviderTest( BouncyHsmFixture fixture )
    {
        _f = fixture;
    }


    /// <summary>
    /// PKCS#11 login state is per application: a second C_Login while another
    /// session is logged in returns CKR_USER_ALREADY_LOGGED_IN.
    /// </summary>
    [Fact]
    public async Task ConcurrentOperationsSucceed()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var p = _f.Provider;
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "concurrent", KeyType = KeyType.EcdsaP256 }, ct );

        using var second = NewProvider();

        try
        {
            var tasks = Enumerable.Range( 0, 32 ).Select( i => Task.Run( async () =>
            {
                var provider = i % 2 == 0 ? (ICryptoProvider) p : second;
                var digest = SHA256.HashData( BitConverter.GetBytes( i ) );
                var signature = ( await provider.SignHashAsync( key, digest, HashAlgorithmName.SHA256, ct ) ).Signature;

                return await provider.VerifyHashAsync( key, digest, signature, HashAlgorithmName.SHA256, ct );
            }, ct ) );

            var results = await Task.WhenAll( tasks );

            Assert.All( results, Assert.True );
        }
        finally
        {
            await p.RemoveKeyPairAsync( key, ct );
        }
    }


    /// <summary>
    /// The native library is shared by all providers in the process: disposing
    /// one provider twice must not unload it under the others.
    /// </summary>
    [Fact]
    public async Task DisposeTwiceKeepsSharedLibraryLoaded()
    {
        Skip();

        var other = NewProvider();
        other.Dispose();
        other.Dispose();

        await AssertProviderWorksAsync( _f.Provider );
    }


    /// <summary>
    /// Each provider holds one reference to the shared library: a constructor
    /// which throws holds none, and a second Dispose releases nothing.
    /// </summary>
    [Fact]
    public void LibraryReferencesAreBalanced()
    {
        Skip();
        var path = _f.Provider.LibraryPath;
        var before = Pkcs11CryptoProvider.LibraryReferences( path );

        Assert.ThrowsAny<Exception>( () => new BouncyHsmCryptoProvider( new BouncyHsmCryptoProviderOptions() { SlotId = 999_999, UserPin = BouncyHsmFixture.UserPin } ) );
        Assert.Equal( before, Pkcs11CryptoProvider.LibraryReferences( path ) );

        var other = NewProvider();
        Assert.Equal( before + 1, Pkcs11CryptoProvider.LibraryReferences( path ) );

        other.Dispose();
        other.Dispose();
        Assert.Equal( before, Pkcs11CryptoProvider.LibraryReferences( path ) );
    }


    /// <summary />
    [Fact]
    public async Task DisposedProviderThrows()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;

        var other = NewProvider();
        other.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>( () => other.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "disposed", KeyType = KeyType.EcdsaP256 }, ct ) );
        await AssertProviderWorksAsync( _f.Provider );
    }


    /// <summary>
    /// Malformed ECDSA signatures shaped like DER, which the ASN.1 parser
    /// rejects with other exceptions than ArgumentException.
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
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var p = _f.Provider;
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "malformed-der", KeyType = KeyType.EcdsaP256 }, ct );

        try
        {
            Assert.False( await p.VerifyHashAsync( key, new byte[ 32 ], Convert.FromHexString( hex ), HashAlgorithmName.SHA256, ct ) );
        }
        finally
        {
            await p.RemoveKeyPairAsync( key, ct );
        }
    }


    /// <summary>
    /// Verification answers false for a malformed signature; it does not throw.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP256, 0 )]
    [InlineData( KeyType.EcdsaP256, 10 )]
    [InlineData( KeyType.EcdsaP256, 72 )]
    [InlineData( KeyType.Rsa2048, 10 )]
    [InlineData( KeyType.Rsa2048, 300 )]
    public async Task MalformedSignatureIsNotValid( KeyType keyType, int length )
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var p = _f.Provider;
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "malformed", KeyType = keyType }, ct );

        try
        {
            var garbage = new byte[ length ];
            Random.Shared.NextBytes( garbage );

            Assert.False( await p.VerifyHashAsync( key, new byte[ 32 ], garbage, HashAlgorithmName.SHA256, ct ) );
        }
        finally
        {
            await p.RemoveKeyPairAsync( key, ct );
        }
    }


    /// <summary>
    /// A key whose public half is already gone must still be removable.
    /// </summary>
    [Fact]
    public async Task RemoveDeletesWhatRemains()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var p = _f.Provider;
        var (key, ids) = await GenerateOutsideAsync( RandomNumberGenerator.GetBytes( 16 ) );

        await _f.Client.RemoveStorageObjectAsync( _f.SlotId, ids.PublicKeyId, ct );

        await p.RemoveKeyPairAsync( key, ct );

        await Assert.ThrowsAsync<CryptographicException>( () => p.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) );
        await Assert.ThrowsAsync<CryptographicException>( () => p.RemoveKeyPairAsync( key, ct ) );
    }


    /// <summary />
    [Fact]
    public async Task DuplicateKeyIdIsReported()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var ckaId = RandomNumberGenerator.GetBytes( 16 );

        var (key, _) = await GenerateOutsideAsync( ckaId );
        await GenerateOutsideAsync( ckaId );

        var ex = await Assert.ThrowsAsync<CryptographicException>( () => _f.Provider.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) );
        Assert.Contains( "more than one", ex.Message );
    }


    /// <summary />
    [Fact]
    public async Task KeyCreatedOutsideLibraryCanBeUsed()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var p = _f.Provider;
        var (key, _) = await GenerateOutsideAsync( RandomNumberGenerator.GetBytes( 20 ) );

        var digest = SHA256.HashData( [ 7 ] );
        var signature = ( await p.SignHashAsync( key, digest, HashAlgorithmName.SHA256, ct ) ).Signature;

        using var ecdsa = ECDsa.Create();
        ecdsa.ImportSubjectPublicKeyInfo( await p.GetPublicKeyAsync( key, ct ), out _ );
        Assert.True( ecdsa.VerifyHash( digest, signature, DSASignatureFormat.Rfc3279DerSequence ) );

        await p.RemoveKeyPairAsync( key, ct );
    }


    /// <summary />
    [Theory]
    [InlineData( "not-hex" )]
    [InlineData( "" )]
    public async Task InvalidKeyIdIsRejected( string keyId )
    {
        Skip();
        var key = new KeyReference() { KeyId = keyId, KeyType = KeyType.EcdsaP256 };

        await Assert.ThrowsAsync<ArgumentException>( () => _f.Provider.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, TestContext.Current.CancellationToken ) );
    }


    /// <summary />
    [Fact]
    public async Task CancelledTokenIsHonoured()
    {
        Skip();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>( () => _f.Provider.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "cancelled", KeyType = KeyType.EcdsaP256 }, cts.Token ) );
    }


    /// <summary>
    /// EC key pair generated through the REST API, not by the provider.
    /// </summary>
    private async Task<(KeyReference Key, GeneratedKeyPairIdsDto Ids)> GenerateOutsideAsync( byte[] ckaId )
    {
        var ids = await _f.Client.GenerateEcKeyPairAsync( _f.SlotId, new GenerateEcKeyPairRequestDto()
        {
            OidOrName = "1.2.840.10045.3.1.7",
            KeyAttributes = new GenerateKeyAttributesDto()
            {
                CkaId = ckaId,
                CkaLabel = "outside",
                Exportable = false,
                Sensitive = true,
                ForSigning = true,
                ForEncryption = false,
                ForDerivation = false,
                ForWrap = false,
            },
        } );

        return (new KeyReference() { KeyId = Convert.ToHexString( ckaId ), KeyType = KeyType.EcdsaP256 }, ids);
    }


    /// <summary />
    private BouncyHsmCryptoProvider NewProvider() => new( new BouncyHsmCryptoProviderOptions()
    {
        SlotId = _f.SlotId,
        UserPin = BouncyHsmFixture.UserPin,
    } );


    /// <summary />
    private static async Task AssertProviderWorksAsync( ICryptoProvider p )
    {
        var ct = TestContext.Current.CancellationToken;
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "works", KeyType = KeyType.EcdsaP256 }, ct );
        var signature = ( await p.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) ).Signature;

        Assert.True( await p.VerifyHashAsync( key, new byte[ 32 ], signature, HashAlgorithmName.SHA256, ct ) );
        await p.RemoveKeyPairAsync( key, ct );
    }


    /// <summary />
    private void Skip()
    {
        Assert.SkipUnless( _f.Enabled, $"BouncyHsm is not running at {_f.Url}." );
    }
}
