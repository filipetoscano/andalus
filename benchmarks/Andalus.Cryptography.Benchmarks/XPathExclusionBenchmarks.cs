using Andalus.Cryptography.Xml;
using BenchmarkDotNet.Attributes;
using System.Security.Cryptography;
using System.Xml;

namespace Andalus.Cryptography.Benchmarks;

/// <summary>
/// XPath exclusions, which are evaluated for each node of the document.
/// </summary>
[MemoryDiagnoser]
public class XPathExclusionBenchmarks
{
    private SigningKey _key = null!;
    private string _xml = null!;
    private XmlDigSigOptions _options = null!;
    private List<XPathExclusion> _exclusions = null!;
    private XmlDocument _signed = null!;


    /// <summary>
    /// In KB.
    /// </summary>
    [Params( 3, 100, 1024 )]
    public int DocumentSize { get; set; }


    /// <summary>
    /// Number of exclusions, each in a transform of its own.
    /// </summary>
    [Params( 0, 1, 3 )]
    public int Exclusions { get; set; }



    /// <summary />
    [GlobalSetup]
    public async Task SetupAsync()
    {
        _key = await SigningKey.CreateAsync( KeyType.EcdsaP256 );
        _xml = Documents.Invoice( DocumentSize );

        _exclusions = Enumerable.Range( 1, Exclusions )
            .Select( i => XPathExclusion.From( $"not( ancestor-or-self::x:unsigned{i} )", ("x", "urn:x") ) )
            .ToList();

        _options = new XmlDigSigOptions()
        {
            Certificate = _key.Certificate,
            ReferenceTransforms = [ .. _exclusions.Select( x => x.ToTransform() ) ],
        };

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
    public bool Verify() => XmlDigSig.Verify( _signed, _key.Certificate, _exclusions ).IsValid;
}
