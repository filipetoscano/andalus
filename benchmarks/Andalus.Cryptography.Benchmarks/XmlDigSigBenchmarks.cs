using Andalus.Cryptography.Xml;
using BenchmarkDotNet.Attributes;
using System.Security.Cryptography;
using System.Xml;

namespace Andalus.Cryptography.Benchmarks;

/// <summary>
/// Key types: enveloped signatures of a very small document.
/// </summary>
[MemoryDiagnoser]
public class XmlDigSigBenchmarks
{
    private const string Xml = "<root><id>1</id><total>100</total></root>";

    private SigningKey _key = null!;
    private XmlDigSigOptions _options = null!;
    private XmlDocument _signed = null!;


    /// <summary />
    [Params( KeyType.EcdsaP256, KeyType.Rsa2048 )]
    public KeyType KeyType { get; set; }


    /// <summary />
    [GlobalSetup]
    public async Task SetupAsync()
    {
        _key = await SigningKey.CreateAsync( KeyType );
        _options = new XmlDigSigOptions() { Certificate = _key.Certificate };
        _signed = Documents.Load( ( await SignAsync() ).OuterXml );

        if ( Verify() == false )
            throw new InvalidOperationException( "The signature to verify is not valid." );
    }


    /// <summary />
    [GlobalCleanup]
    public void Cleanup() => _key.Dispose();


    /// <summary>
    /// Includes loading the document, since signing changes it.
    /// </summary>
    [Benchmark]
    public Task<XmlDocument> SignAsync()
    {
        return XmlDigSig.SignAsync( SignatureType.Enveloped, Documents.Load( Xml ), _key.Provider, _key.Reference, HashAlgorithmName.SHA256, _options );
    }


    /// <summary />
    [Benchmark]
    public bool Verify() => XmlDigSig.Verify( _signed, _key.Certificate ).IsValid;
}
