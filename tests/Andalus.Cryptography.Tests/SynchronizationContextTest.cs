using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Andalus.Cryptography.Tests;

/// <summary>
/// A caller which blocks on an asynchronous call, on a single-threaded
/// synchronization context (UI, legacy ASP.NET), must not deadlock: the
/// library's continuations must not wait for the blocked thread.
/// </summary>
public class SynchronizationContextTest
{
    /// <summary />
    [Fact]
    public async Task FileCryptoProviderDoesNotDeadlock()
    {
        var p = new FileCryptoProvider( new FilesystemKeyStoreOptions()
        {
            RootDirectory = Path.Combine( Environment.CurrentDirectory, "tests" ),
        } );

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = nameof( FileCryptoProviderDoesNotDeadlock ),
            KeyType = KeyType.EcdsaP256,
        }, TestContext.Current.CancellationToken );

        try
        {
            var hash = SHA256.HashData( "data"u8 );
            var result = await BlockOnSingleThreadedContext( () => p.SignHashAsync( key, hash, HashAlgorithmName.SHA256 ) );

            Assert.NotEmpty( result.Signature );
        }
        finally
        {
            await p.RemoveKeyPairAsync( key, TestContext.Current.CancellationToken );
        }
    }


    /// <summary />
    [Fact]
    public async Task KeyStoreCryptoProviderDoesNotDeadlock()
    {
        var p = new KeyStoreCryptoProvider( new SlowKeyStore( new MemoryKeyStore() ) );

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = nameof( KeyStoreCryptoProviderDoesNotDeadlock ),
            KeyType = KeyType.EcdsaP256,
        }, TestContext.Current.CancellationToken );

        var hash = SHA256.HashData( "data"u8 );

        var result = await BlockOnSingleThreadedContext( () => p.SignHashAsync( key, hash, HashAlgorithmName.SHA256 ) );
        Assert.NotEmpty( result.Signature );

        var publicKey = await BlockOnSingleThreadedContext( () => p.GetPublicKeyAsync( key ) );
        Assert.NotEmpty( publicKey );
    }


    /// <summary>
    /// CSRs and certificates call the provider, and resolve its hash algorithm.
    /// </summary>
    [Fact]
    public async Task CsrAndCertificateDoNotDeadlock()
    {
        var inner = new MemoryCryptoProvider();
        var p = new SlowProvider( inner );

        var key = await inner.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = nameof( CsrAndCertificateDoNotDeadlock ),
            KeyType = KeyType.EcdsaP256,
        }, TestContext.Current.CancellationToken );

        var csr = await BlockOnSingleThreadedContext( () => CsrSigner.CreateAsync( p, key, new CsrData() { CommonName = "Test", Country = "PT" } ) );
        var cert = await BlockOnSingleThreadedContext( () => X509.SelfSignAsync( p, key, csr ) );

        Assert.NotNull( cert );
    }


    /// <summary>
    /// Runs <paramref name="call" /> on a single-threaded context, blocking that
    /// thread until it completes: fails after 10 s if it deadlocks.
    /// </summary>
    private static async Task<T> BlockOnSingleThreadedContext<T>( Func<Task<T>> call )
    {
        var done = new TaskCompletionSource<T>( TaskCreationOptions.RunContinuationsAsynchronously );
        var context = new SingleThreadContext();

        context.Post( _ =>
        {
            try
            {
                done.SetResult( call().GetAwaiter().GetResult() );
            }
            catch ( Exception ex )
            {
                done.SetException( ex );
            }
        }, null );

        try
        {
            return await done.Task.WaitAsync( TimeSpan.FromSeconds( 10 ), TestContext.Current.CancellationToken );
        }
        finally
        {
            context.Complete();
        }
    }


    /// <summary>
    /// Awaits before each call, as a store backed by a database or a network
    /// service does. Its own awaits must not capture the context either: that
    /// is up to whoever writes the store.
    /// </summary>
    private sealed class SlowKeyStore( IKeyStore inner ) : IKeyStore
    {
        public async Task CreateAsync( KeypairRecord record, CancellationToken cancellationToken )
        {
            await Task.Delay( 10, cancellationToken ).ConfigureAwait( false );
            await inner.CreateAsync( record, cancellationToken ).ConfigureAwait( false );
        }

        public async Task<RemoveResult> RemoveAsync( string keyId, CancellationToken cancellationToken )
        {
            await Task.Delay( 10, cancellationToken ).ConfigureAwait( false );
            return await inner.RemoveAsync( keyId, cancellationToken ).ConfigureAwait( false );
        }

        public async Task<KeypairRecord> RetrieveAsync( string keyId, CancellationToken cancellationToken )
        {
            await Task.Delay( 10, cancellationToken ).ConfigureAwait( false );
            return await inner.RetrieveAsync( keyId, cancellationToken ).ConfigureAwait( false );
        }
    }


    /// <summary>
    /// Awaits before each call, as a provider backed by a network service does.
    /// </summary>
    private sealed class SlowProvider( ICryptoProvider inner ) : ICryptoProvider
    {
        public async Task<SignResult> SignHashAsync( KeyReference key, ReadOnlyMemory<byte> hash, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default )
        {
            await Task.Delay( 10, cancellationToken ).ConfigureAwait( false );
            return await inner.SignHashAsync( key, hash, hashAlgorithm, cancellationToken ).ConfigureAwait( false );
        }

        public async Task<byte[]> GetPublicKeyAsync( KeyReference key, CancellationToken cancellationToken = default )
        {
            await Task.Delay( 10, cancellationToken ).ConfigureAwait( false );
            return await inner.GetPublicKeyAsync( key, cancellationToken ).ConfigureAwait( false );
        }

        public async ValueTask<HashAlgorithmName?> GetRequiredHashAlgorithmAsync( KeyReference key, CancellationToken cancellationToken = default )
        {
            await Task.Delay( 10, cancellationToken ).ConfigureAwait( false );
            return null;
        }

        public Task<KeyReference> CreateKeyPairAsync( KeyCreationOptions options, CancellationToken cancellationToken = default ) => inner.CreateKeyPairAsync( options, cancellationToken );

        public Task<KeyReference> ImportKeyPairAsync( KeyCreationOptions options, KeyPair keyPair, CancellationToken cancellationToken = default ) => inner.ImportKeyPairAsync( options, keyPair, cancellationToken );

        public Task<RemoveResult> RemoveKeyPairAsync( KeyReference key, CancellationToken cancellationToken = default ) => inner.RemoveKeyPairAsync( key, cancellationToken );

        public Task<bool> VerifyHashAsync( KeyReference key, ReadOnlyMemory<byte> hash, ReadOnlyMemory<byte> signature, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default ) => inner.VerifyHashAsync( key, hash, signature, hashAlgorithm, cancellationToken );
    }


    /// <summary>
    /// Runs everything posted to it on one thread, as a UI thread does.
    /// </summary>
    private sealed class SingleThreadContext : SynchronizationContext
    {
        private readonly BlockingCollection<(SendOrPostCallback Callback, object? State)> _queue = new();


        public SingleThreadContext()
        {
            var thread = new Thread( () =>
            {
                SetSynchronizationContext( this );

                foreach ( var (callback, state) in _queue.GetConsumingEnumerable() )
                    callback( state );
            } )
            { IsBackground = true };

            thread.Start();
        }


        public override void Post( SendOrPostCallback d, object? state )
        {
            // After a deadlock, the queue no longer accepts work: drop it
            if ( _queue.IsAddingCompleted == false )
                _queue.TryAdd( (d, state) );
        }

        public override void Send( SendOrPostCallback d, object? state ) => throw new NotSupportedException();

        public void Complete() => _queue.CompleteAdding();
    }
}
