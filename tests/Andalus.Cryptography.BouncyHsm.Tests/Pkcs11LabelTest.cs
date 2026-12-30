using Andalus.Cryptography.Pkcs11;
using BouncyHsm.Client;
using System.Security.Cryptography;

namespace Andalus.Cryptography.BouncyHsm.Tests;

/// <summary>
/// Pkcs11CryptoProvider with keys identified by CKA_LABEL and read/write
/// sessions only: the configuration used for Thales CADP.
/// </summary>
public sealed class Pkcs11LabelTest : IDisposable
{
    private readonly BouncyHsmFixture _f;
    private readonly Pkcs11CryptoProvider? _p;


    /// <summary />
    public Pkcs11LabelTest( BouncyHsmFixture fixture )
    {
        _f = fixture;

        if ( _f.Enabled == true )
        {
            _p = new Pkcs11CryptoProvider( new Pkcs11CryptoProviderOptions()
            {
                LibraryPath = _f.Provider.LibraryPath,
                SlotId = _f.SlotId,
                UserPin = BouncyHsmFixture.UserPin,
                KeyIdentifier = Pkcs11KeyIdentifier.Label,
                ReadWriteSessions = true,
            } );
        }
    }


    /// <summary />
    public void Dispose()
    {
        _p?.Dispose();
    }


    /// <summary />
    private Pkcs11CryptoProvider P => _p!;


    /// <summary />
    [Theory]
    [InlineData( KeyType.Rsa2048, "SHA256" )]
    [InlineData( KeyType.Rsa3072, "SHA384" )]
    [InlineData( KeyType.EcdsaP256, "SHA256" )]
    [InlineData( KeyType.EcdsaP384, "SHA384" )]
    public async Task KeyIdIsTheKeyName( KeyType keyType, string hash )
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var name = UniqueName( "roundtrip" );
        var hashAlgorithm = new HashAlgorithmName( hash );

        var key = await P.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = name, KeyType = keyType }, ct );

        try
        {
            Assert.Equal( name, key.KeyId );

            var digest = HashData( hashAlgorithm, [ 1, 2, 3 ] );
            var signature = ( await P.SignHashAsync( key, digest, hashAlgorithm, ct ) ).Signature;

            Assert.True( await P.VerifyHashAsync( key, digest, signature, hashAlgorithm, ct ) );
            Assert.True( VerifyLocally( keyType, await P.GetPublicKeyAsync( key, ct ), digest, signature, hashAlgorithm ) );
        }
        finally
        {
            await P.RemoveKeyPairAsync( key, ct );
        }

        await Assert.ThrowsAsync<CryptographicException>( () => P.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) );
        await Assert.ThrowsAsync<CryptographicException>( () => P.RemoveKeyPairAsync( key, ct ) );
    }


    /// <summary>
    /// Labels are free text: anything other than an empty string.
    /// </summary>
    [Theory]
    [InlineData( "with spaces and # and :" )]
    [InlineData( "não-ASCII €" )]
    public async Task AnyLabelIsAKeyId( string prefix )
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var name = UniqueName( prefix );

        var key = await P.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = name, KeyType = KeyType.EcdsaP256 }, ct );

        try
        {
            KeyReference parsed = key.ToString();
            var signature = ( await P.SignHashAsync( parsed, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) ).Signature;

            Assert.True( await P.VerifyHashAsync( parsed, new byte[ 32 ], signature, HashAlgorithmName.SHA256, ct ) );
        }
        finally
        {
            await P.RemoveKeyPairAsync( key, ct );
        }
    }


    /// <summary />
    [Fact]
    public async Task DuplicateKeyNameIsRejected()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var name = UniqueName( "duplicate" );

        var key = await P.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = name, KeyType = KeyType.EcdsaP256 }, ct );

        try
        {
            var ex = await Assert.ThrowsAsync<CryptographicException>( () => P.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = name, KeyType = KeyType.Rsa2048 }, ct ) );
            Assert.Contains( "already exists", ex.Message );

            // The first key is untouched
            var signature = ( await P.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) ).Signature;
            Assert.True( await P.VerifyHashAsync( key, new byte[ 32 ], signature, HashAlgorithmName.SHA256, ct ) );
        }
        finally
        {
            await P.RemoveKeyPairAsync( key, ct );
        }
    }


    /// <summary>
    /// A key whose name is taken by a single half (the other one deleted
    /// outside the library) is still a key with that name.
    /// </summary>
    [Fact]
    public async Task NameOfHalfKeyIsTaken()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var (key, ids) = await GenerateOutsideAsync( UniqueName( "half" ) );

        await _f.Client.RemoveStorageObjectAsync( _f.SlotId, ids.PrivateKeyId, ct );

        await Assert.ThrowsAsync<CryptographicException>( () => P.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = key.KeyId, KeyType = KeyType.EcdsaP256 }, ct ) );

        await P.RemoveKeyPairAsync( key, ct );
    }


    /// <summary />
    [Fact]
    public async Task KeyCreatedOutsideLibraryCanBeUsed()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var (key, _) = await GenerateOutsideAsync( UniqueName( "outside" ) );

        var digest = SHA256.HashData( [ 7 ] );
        var signature = ( await P.SignHashAsync( key, digest, HashAlgorithmName.SHA256, ct ) ).Signature;

        Assert.True( VerifyLocally( KeyType.EcdsaP256, await P.GetPublicKeyAsync( key, ct ), digest, signature, HashAlgorithmName.SHA256 ) );

        await P.RemoveKeyPairAsync( key, ct );
    }


    /// <summary>
    /// A key whose public half is already gone must still be removable.
    /// </summary>
    [Fact]
    public async Task RemoveDeletesWhatRemains()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var (key, ids) = await GenerateOutsideAsync( UniqueName( "remains" ) );

        await _f.Client.RemoveStorageObjectAsync( _f.SlotId, ids.PublicKeyId, ct );

        await P.RemoveKeyPairAsync( key, ct );

        await Assert.ThrowsAsync<CryptographicException>( () => P.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) );
    }


    /// <summary />
    [Fact]
    public async Task DuplicateLabelIsReported()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var name = UniqueName( "ambiguous" );

        var (key, first) = await GenerateOutsideAsync( name );
        var (_, second) = await GenerateOutsideAsync( name );

        try
        {
            var ex = await Assert.ThrowsAsync<CryptographicException>( () => P.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) );
            Assert.Contains( "more than one", ex.Message );
        }
        finally
        {
            foreach ( var ids in new[] { first, second } )
            {
                await _f.Client.RemoveStorageObjectAsync( _f.SlotId, ids.PrivateKeyId, ct );
                await _f.Client.RemoveStorageObjectAsync( _f.SlotId, ids.PublicKeyId, ct );
            }
        }
    }


    /// <summary />
    [Fact]
    public async Task EmptyKeyIdIsRejected()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var key = new KeyReference() { KeyId = "", KeyType = KeyType.EcdsaP256 };

        await Assert.ThrowsAsync<ArgumentException>( () => P.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) );
        await Assert.ThrowsAsync<ArgumentException>( () => P.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "", KeyType = KeyType.EcdsaP256 }, ct ) );
    }


    /// <summary>
    /// Keys identified by label have no CKA_ID: a hex key id is just a label
    /// which does not exist, not a CKA_ID.
    /// </summary>
    [Fact]
    public async Task CkaIdIsNotAKeyId()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var key = await _f.Provider.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = UniqueName( "by-id" ), KeyType = KeyType.EcdsaP256 }, ct );

        try
        {
            await Assert.ThrowsAsync<CryptographicException>( () => P.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) );
        }
        finally
        {
            await _f.Provider.RemoveKeyPairAsync( key, ct );
        }
    }


    /// <summary>
    /// EC key pair generated through the REST API, not by the provider.
    /// </summary>
    private async Task<(KeyReference Key, GeneratedKeyPairIdsDto Ids)> GenerateOutsideAsync( string label )
    {
        var ids = await _f.Client.GenerateEcKeyPairAsync( _f.SlotId, new GenerateEcKeyPairRequestDto()
        {
            OidOrName = "1.2.840.10045.3.1.7",
            KeyAttributes = new GenerateKeyAttributesDto()
            {
                CkaId = RandomNumberGenerator.GetBytes( 16 ),
                CkaLabel = label,
                Exportable = false,
                Sensitive = true,
                ForSigning = true,
                ForEncryption = false,
                ForDerivation = false,
                ForWrap = false,
            },
        } );

        return (new KeyReference() { KeyId = label, KeyType = KeyType.EcdsaP256 }, ids);
    }


    /// <summary />
    private static string UniqueName( string prefix ) => $"{prefix}-{Guid.NewGuid():N}";


    /// <summary />
    private static byte[] HashData( HashAlgorithmName hashAlgorithm, byte[] data )
    {
        using var h = IncrementalHash.CreateHash( hashAlgorithm );
        h.AppendData( data );
        return h.GetHashAndReset();
    }


    /// <summary />
    private static bool VerifyLocally( KeyType keyType, byte[] spki, byte[] digest, byte[] signature, HashAlgorithmName hashAlgorithm )
    {
        if ( keyType.Family() == KeyFamily.Ecdsa )
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo( spki, out _ );
            return ecdsa.VerifyHash( digest, signature, DSASignatureFormat.Rfc3279DerSequence );
        }

        using var rsa = RSA.Create();
        rsa.ImportSubjectPublicKeyInfo( spki, out _ );
        return rsa.VerifyHash( digest, signature, hashAlgorithm, RSASignaturePadding.Pkcs1 );
    }


    /// <summary />
    private void Skip()
    {
        Assert.SkipUnless( _f.Enabled, $"BouncyHsm is not running at {_f.Url}." );
    }
}
