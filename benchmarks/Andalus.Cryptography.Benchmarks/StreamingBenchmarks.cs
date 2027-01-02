using Andalus.Cryptography.Xml;
using BenchmarkDotNet.Attributes;
using System.Security.Cryptography;
using System.Text;

namespace Andalus.Cryptography.Benchmarks;

/// <summary>
/// Streaming signatures: compare with <see cref="DocumentSizeBenchmarks" />.
/// </summary>
[MemoryDiagnoser]
public class StreamingBenchmarks
{
    private SigningKey _key = null!;
    private byte[] _xml = null!;
    private byte[] _signed = null!;


    /// <summary>
    /// In KB.
    /// </summary>
    [Params( 3, 100, 5 * 1024 )]
    public int DocumentSize { get; set; }


    /// <summary />
    [GlobalSetup]
    public async Task SetupAsync()
    {
        _key = await SigningKey.CreateAsync( KeyType.EcdsaP256 );
        _xml = Encoding.UTF8.GetBytes( Documents.Invoice( DocumentSize ) );

        var signed = new MemoryStream();
        await SignAsync( signed );
        _signed = signed.ToArray();

        if ( await VerifyAsync() == false )
            throw new InvalidOperationException( "The signature to verify is not valid." );
    }


    /// <summary />
    [GlobalCleanup]
    public void Cleanup() => _key.Dispose();


    /// <summary />
    [Benchmark]
    public Task SignAsync() => SignAsync( Stream.Null );


    /// <summary />
    [Benchmark]
    public async Task<bool> VerifyAsync()
    {
        return ( await StreamingXmlDigSig.VerifyAsync( new MemoryStream( _signed ), _key.Certificate ) ).IsValid;
    }


    /// <summary />
    private Task SignAsync( Stream output )
    {
        return StreamingXmlDigSig.SignEnvelopedAsync( new MemoryStream( _xml ), output, _key.Provider, _key.Reference, HashAlgorithmName.SHA256 );
    }
}
