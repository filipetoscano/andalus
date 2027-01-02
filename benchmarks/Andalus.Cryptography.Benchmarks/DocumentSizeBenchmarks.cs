using Andalus.Cryptography.Xml;
using BenchmarkDotNet.Attributes;
using System.Security.Cryptography;
using System.Xml;

namespace Andalus.Cryptography.Benchmarks;

/// <summary>
/// Document sizes: time and memory should grow in proportion.
/// </summary>
[MemoryDiagnoser]
public class DocumentSizeBenchmarks
{
    private SigningKey _key = null!;
    private string _xml = null!;
    private XmlDigSigOptions _options = null!;
    private XmlDocument _signed = null!;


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
        _xml = Documents.Invoice( DocumentSize );
        _options = new XmlDigSigOptions() { Certificate = _key.Certificate };
        _signed = Documents.Load( ( await SignAsync() ).OuterXml );

        if ( Verify() == false )
            throw new InvalidOperationException( "The signature to verify is not valid." );
    }


    /// <summary />
    [GlobalCleanup]
    public void Cleanup() => _key.Dispose();


    /// <summary>
    /// Only loads the document, which is part of the time to sign.
    /// </summary>
    [Benchmark]
    public XmlDocument Load() => Documents.Load( _xml );


    /// <summary>
    /// Includes loading the document, since signing changes it.
    /// </summary>
    [Benchmark]
    public Task<XmlDocument> SignAsync()
    {
        return XmlDigSig.SignAsync( SignatureType.Enveloped, Documents.Load( _xml ), _key.Provider, _key.Reference, HashAlgorithmName.SHA256, _options );
    }


    /// <summary />
    [Benchmark]
    public bool Verify() => XmlDigSig.Verify( _signed, _key.Certificate ).IsValid;
}
