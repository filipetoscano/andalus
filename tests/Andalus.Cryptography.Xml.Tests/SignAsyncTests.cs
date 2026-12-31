using Microsoft.Extensions.DependencyInjection;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests;

/// <summary>
/// Signing calls the provider asynchronously: it does not block, and it can be
/// cancelled.
/// </summary>
[Collection( nameof( Fixture ) )]
public class SignAsyncTests
{
    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;


    /// <summary />
    public SignAsyncTests( Fixture fixture )
    {
        _f = fixture;
        _cp = fixture.Services.GetRequiredService<ICryptoProvider>();
    }


    /// <summary>
    /// Under a single-threaded synchronization context (UI, legacy ASP.NET),
    /// blocking on the provider deadlocked: its continuation waited for the
    /// thread which was blocked.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.Rsa2048 )]
    public async Task CompletesOnSingleThreadedContext( KeyType keyType )
    {
        var b = _f.Get( keyType );
        var provider = new NetworkLikeProvider( _cp );
        var done = new TaskCompletionSource<XmlDocument>( TaskCreationOptions.RunContinuationsAsynchronously );
        var cancellationToken = TestContext.Current.CancellationToken;

        using var context = new SingleThreadContext();

        context.Post( async _ =>
        {
            try
            {
                done.SetResult( await XmlDigSig.SignAsync( SignatureType.Enveloped, Load(), provider, b.KeyReference, HashAlgorithmName.SHA256, cancellationToken: cancellationToken ) );
            }
            catch ( Exception ex )
            {
                done.SetException( ex );
            }
        }, null );

        var signed = await done.Task.WaitAsync( TimeSpan.FromSeconds( 10 ), TestContext.Current.CancellationToken );

        Assert.True( XmlDigSig.VerifyAll( signed, b.Certificate ) );
        Assert.True( provider.Calls > 0 );
    }


    /// <summary />
    [Theory]
    [InlineData( SignatureType.Enveloped )]
    [InlineData( SignatureType.Enveloping )]
    [InlineData( SignatureType.Detached )]
    public async Task CancellationReachesProvider( SignatureType signatureType )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var provider = new NetworkLikeProvider( _cp ) { Delay = TimeSpan.FromSeconds( 30 ) };

        using var cts = new CancellationTokenSource( TimeSpan.FromMilliseconds( 100 ) );

        // Without the token, the provider would wait 30 s: fail at 10 s instead
        await Assert.ThrowsAnyAsync<OperationCanceledException>( () =>
            XmlDigSig.SignAsync( signatureType, Load(), provider, b.KeyReference, HashAlgorithmName.SHA256, cancellationToken: cts.Token )
                .WaitAsync( TimeSpan.FromSeconds( 10 ), TestContext.Current.CancellationToken ) );

        Assert.Equal( cts.Token, provider.LastToken );
    }


    /// <summary>
    /// An already cancelled signature does not call the provider, nor change
    /// the document.
    /// </summary>
    [Theory]
    [InlineData( SignatureType.Enveloped )]
    [InlineData( SignatureType.Enveloping )]
    [InlineData( SignatureType.Detached )]
    public async Task CancelledBeforeSigning( SignatureType signatureType )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var provider = new NetworkLikeProvider( _cp );
        var doc = Load();
        var before = doc.OuterXml;

        await Assert.ThrowsAnyAsync<OperationCanceledException>( () =>
            XmlDigSig.SignAsync( signatureType, doc, provider, b.KeyReference, HashAlgorithmName.SHA256, cancellationToken: new CancellationToken( true ) ) );

        Assert.Equal( 0, provider.Calls );
        Assert.Equal( before, doc.OuterXml );
    }


    /// <summary />
    private static XmlDocument Load()
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( "<root><data>value</data></root>" );
        return doc;
    }


    /// <summary>
    /// Awaits before signing, as a provider which calls a network service does.
    /// Like the providers of this repository, it does not use ConfigureAwait.
    /// </summary>
    private sealed class NetworkLikeProvider( ICryptoProvider inner ) : ICryptoProvider
    {
        public TimeSpan Delay { get; init; } = TimeSpan.FromMilliseconds( 10 );

        public int Calls { get; private set; }

        public CancellationToken LastToken { get; private set; }


        public async Task<SignResult> SignHashAsync( KeyReference key, ReadOnlyMemory<byte> hash, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default )
        {
            this.Calls++;
            this.LastToken = cancellationToken;

            await Task.Delay( this.Delay, cancellationToken );
            return await inner.SignHashAsync( key, hash, hashAlgorithm, cancellationToken );
        }

        public Task<KeyReference> CreateKeyPairAsync( KeyCreationOptions options, CancellationToken cancellationToken = default ) => inner.CreateKeyPairAsync( options, cancellationToken );

        public Task<byte[]> GetPublicKeyAsync( KeyReference key, CancellationToken cancellationToken = default ) => inner.GetPublicKeyAsync( key, cancellationToken );

        public Task<KeyReference> ImportKeyPairAsync( KeyCreationOptions options, KeyPair keyPair, CancellationToken cancellationToken = default ) => inner.ImportKeyPairAsync( options, keyPair, cancellationToken );

        public Task<RemoveResult> RemoveKeyPairAsync( KeyReference key, CancellationToken cancellationToken = default ) => inner.RemoveKeyPairAsync( key, cancellationToken );

        public Task<bool> VerifyHashAsync( KeyReference key, ReadOnlyMemory<byte> hash, ReadOnlyMemory<byte> signature, HashAlgorithmName hashAlgorithm, CancellationToken cancellationToken = default ) => inner.VerifyHashAsync( key, hash, signature, hashAlgorithm, cancellationToken );
    }


    /// <summary>
    /// Runs everything posted to it on one thread, as a UI thread does.
    /// </summary>
    private sealed class SingleThreadContext : SynchronizationContext, IDisposable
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


        public override void Post( SendOrPostCallback d, object? state ) => _queue.Add( (d, state) );

        public override void Send( SendOrPostCallback d, object? state ) => throw new NotSupportedException();

        public void Dispose() => _queue.CompleteAdding();
    }
}
