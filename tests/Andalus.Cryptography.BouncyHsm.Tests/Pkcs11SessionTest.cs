using BouncyHsm.Client;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using System.Security.Cryptography;
using CKR = Net.Pkcs11Interop.Common.CKR;

namespace Andalus.Cryptography.BouncyHsm.Tests;

/// <summary>
/// Reuse of sessions, against a real token.
/// </summary>
public sealed class Pkcs11SessionTest : IAsyncLifetime
{
    private static readonly byte[] Digest = SHA256.HashData( "data"u8 );

    private readonly BouncyHsmFixture _f;
    private KeyReference _key = null!;
    private ECDsa _publicKey = null!;


    /// <summary />
    public Pkcs11SessionTest( BouncyHsmFixture fixture )
    {
        _f = fixture;
    }


    /// <summary />
    public async ValueTask InitializeAsync()
    {
        if ( _f.Enabled == false )
            return;

        _key = await _f.Provider.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "sessions", KeyType = KeyType.EcdsaP256 }, Ct );
        _publicKey = ECDsa.Create();
        _publicKey.ImportSubjectPublicKeyInfo( await _f.Provider.GetPublicKeyAsync( _key, Ct ), out _ );
    }


    /// <summary />
    public async ValueTask DisposeAsync()
    {
        if ( _f.Enabled == false )
            return;

        _publicKey.Dispose();
        await _f.Provider.RemoveKeyPairAsync( _key, CancellationToken.None );
    }


    /// <summary />
    [Theory]
    [InlineData( 0, 0 )]
    [InlineData( 1, 1 )]
    [InlineData( 16, 1 )]
    public async Task SessionsAreKept( int maxSessions, int expected )
    {
        Skip();
        using var p = NewProvider( maxSessions );

        for ( var i = 0; i < 3; i++ )
        {
            await AssertSignsAsync( p );
            Assert.Equal( expected, p.IdleSessions );
        }
    }


    /// <summary />
    [Fact]
    public async Task ManyThreadsShareFewSessions()
    {
        Skip();
        using var p = NewProvider( 2 );

        await Task.WhenAll( Enumerable.Range( 0, 64 ).Select( i => Task.Run( async () =>
        {
            var digest = SHA256.HashData( BitConverter.GetBytes( i ) );
            var signature = ( await p.SignHashAsync( _key, digest, HashAlgorithmName.SHA256, Ct ) ).Signature;

            Assert.True( _publicKey.VerifyHash( digest, signature, DSASignatureFormat.Rfc3279DerSequence ) );
            Assert.True( await p.VerifyHashAsync( _key, digest, signature, HashAlgorithmName.SHA256, Ct ) );
            Assert.False( await p.VerifyHashAsync( _key, Digest, signature, HashAlgorithmName.SHA256, Ct ) );
        }, Ct ) ) );

        Assert.InRange( p.IdleSessions, 1, 2 );
    }


    /// <summary>
    /// As when the HSM restarts.
    /// </summary>
    [Fact]
    public async Task ClosedSessionsAreReplaced()
    {
        Skip();
        using var p = NewProvider();
        var signature = await AssertSignsAsync( p );

        p.Slot.CloseAllSessions();
        await AssertSignsAsync( p );

        p.Slot.CloseAllSessions();
        Assert.True( await p.VerifyHashAsync( _key, Digest, signature, HashAlgorithmName.SHA256, Ct ) );

        p.Slot.CloseAllSessions();
        await p.GetPublicKeyAsync( _key, Ct );
        Assert.Equal( 1, p.IdleSessions );
    }


    /// <summary>
    /// The token does not fail then: it shows no private keys.
    /// </summary>
    [Fact]
    public async Task LoggedOutSessionsAreReplaced()
    {
        Skip();
        using var p = NewProvider();
        await AssertSignsAsync( p );

        using ( var session = p.Slot.OpenSession( SessionType.ReadOnly ) )
            session.Logout();

        await AssertSignsAsync( p );
    }


    /// <summary>
    /// An idle session keeps the process logged in, and the token then accepts any
    /// PIN.
    /// </summary>
    [Fact]
    public async Task WrongPinIsRejectedWhileLoggedIn()
    {
        Skip();
        using var p = NewProvider();
        await AssertSignsAsync( p );
        Assert.Equal( 1, p.IdleSessions );

        using ( var wrong = NewProvider( pin: "000000" ) )
        {
            var ex = await Assert.ThrowsAsync<Pkcs11Exception>( () => wrong.SignHashAsync( _key, Digest, HashAlgorithmName.SHA256, Ct ) );
            Assert.Equal( CKR.CKR_PIN_INCORRECT, ex.RV );
        }

        using var right = NewProvider();
        await AssertSignsAsync( right );
        await AssertSignsAsync( p );
    }


    /// <summary>
    /// Keys are looked up each time, so changes made outside of the provider count.
    /// </summary>
    [Fact]
    public async Task KeysChangedOutsideAreSeen()
    {
        Skip();
        using var p = NewProvider();
        var ckaId = RandomNumberGenerator.GetBytes( 16 );
        var key = new KeyReference() { KeyId = Convert.ToHexString( ckaId ), KeyType = KeyType.EcdsaP256 };

        var first = await GenerateAsync( ckaId );
        await p.SignHashAsync( key, Digest, HashAlgorithmName.SHA256, Ct );

        var second = await GenerateAsync( ckaId );
        var ex = await Assert.ThrowsAsync<CryptographicException>( () => p.SignHashAsync( key, Digest, HashAlgorithmName.SHA256, Ct ) );
        Assert.Contains( "more than one", ex.Message );

        await _f.Client.RemoveStorageObjectAsync( _f.SlotId, first.PrivateKeyId, Ct );
        await _f.Client.RemoveStorageObjectAsync( _f.SlotId, first.PublicKeyId, Ct );
        var signature = ( await p.SignHashAsync( key, Digest, HashAlgorithmName.SHA256, Ct ) ).Signature;
        Assert.True( await p.VerifyHashAsync( key, Digest, signature, HashAlgorithmName.SHA256, Ct ) );

        await _f.Client.RemoveStorageObjectAsync( _f.SlotId, second.PrivateKeyId, Ct );
        await _f.Client.RemoveStorageObjectAsync( _f.SlotId, second.PublicKeyId, Ct );
        ex = await Assert.ThrowsAsync<CryptographicException>( () => p.SignHashAsync( key, Digest, HashAlgorithmName.SHA256, Ct ) );
        Assert.Contains( "not found", ex.Message );
    }


    /// <summary>
    /// Operations either end, or do not start.
    /// </summary>
    [Fact]
    public async Task DisposeWhileSigning()
    {
        Skip();
        var p = NewProvider( 4 );
        var started = new TaskCompletionSource();

        var tasks = Enumerable.Range( 0, 8 ).Select( _ => Task.Run( async () =>
        {
            try
            {
                for ( var i = 0; i < 100; i++ )
                {
                    await AssertSignsAsync( p );
                    started.TrySetResult();
                }

                return false;
            }
            catch ( ObjectDisposedException )
            {
                return true;
            }
        }, Ct ) ).ToArray();

        await Task.WhenAny( started.Task, Task.WhenAll( tasks ) );
        p.Dispose();

        Assert.Contains( true, await Task.WhenAll( tasks ) );
        Assert.Equal( 0, p.IdleSessions );
        await AssertSignsAsync( _f.Provider );
    }


    /// <summary />
    [Fact]
    public void InvalidOptionsAreRejected()
    {
        Skip();

        Assert.Throws<ArgumentOutOfRangeException>( () => NewProvider( -1 ) );
        Assert.Throws<ArgumentOutOfRangeException>( () => NewProvider( idleTimeout: TimeSpan.Zero ) );
        Assert.Throws<ArgumentOutOfRangeException>( () => NewProvider( idleTimeout: TimeSpan.FromDays( 100 ) ) );
    }


    /// <summary>
    /// With the real clock.
    /// </summary>
    [Fact]
    public async Task IdleSessionIsClosed()
    {
        Skip();
        using var p = NewProvider( idleTimeout: TimeSpan.FromMilliseconds( 200 ) );
        await AssertSignsAsync( p );

        for ( var i = 0; i < 100 && p.IdleSessions > 0; i++ )
            await Task.Delay( 50, Ct );

        Assert.Equal( 0, p.IdleSessions );
        await AssertSignsAsync( p );
    }


    /// <summary />
    private static CancellationToken Ct => TestContext.Current.CancellationToken;


    /// <summary />
    private async Task<byte[]> AssertSignsAsync( BouncyHsmCryptoProvider p )
    {
        var signature = ( await p.SignHashAsync( _key, Digest, HashAlgorithmName.SHA256, Ct ) ).Signature;
        Assert.True( _publicKey.VerifyHash( Digest, signature, DSASignatureFormat.Rfc3279DerSequence ) );

        return signature;
    }


    /// <summary />
    private Task<GeneratedKeyPairIdsDto> GenerateAsync( byte[] ckaId )
    {
        return _f.Client.GenerateEcKeyPairAsync( _f.SlotId, new GenerateEcKeyPairRequestDto()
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
        }, Ct );
    }


    /// <summary />
    private BouncyHsmCryptoProvider NewProvider( int maxSessions = 16, string pin = BouncyHsmFixture.UserPin, TimeSpan? idleTimeout = null ) => new( new BouncyHsmCryptoProviderOptions()
    {
        SlotId = _f.SlotId,
        UserPin = pin,
        MaxSessions = maxSessions,
        SessionIdleTimeout = idleTimeout ?? TimeSpan.FromMinutes( 5 ),
    } );


    /// <summary />
    private void Skip()
    {
        Assert.SkipUnless( _f.Enabled, $"BouncyHsm is not running at {_f.Url}." );
    }
}
