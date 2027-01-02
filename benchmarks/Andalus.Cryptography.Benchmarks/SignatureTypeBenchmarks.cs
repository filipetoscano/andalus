using Andalus.Cryptography.Xml;
using Andalus.Xml.Ubl;
using BenchmarkDotNet.Attributes;
using System.Security.Cryptography;
using System.Xml;

namespace Andalus.Cryptography.Benchmarks;

/// <summary>
/// Signature types and profiles, for an invoice of 3 KB.
/// </summary>
[MemoryDiagnoser]
public class SignatureTypeBenchmarks
{
    private static readonly List<XPathExclusion> _allowed = UblExtensionPlacement.GetXPathExclusions( "Issuer" );

    private SigningKey _key = null!;
    private string _xml = null!;
    private XmlDigSigOptions _options = null!;
    private XmlDocument _document = null!;
    private XmlDocument _signed = null!;


    /// <summary />
    [Params( SignatureFormat.Enveloped, SignatureFormat.Enveloping, SignatureFormat.Detached, SignatureFormat.Ubl )]
    public SignatureFormat Format { get; set; }


    /// <summary />
    [Params( SignatureProfile.XmlDigSig, SignatureProfile.XadesEn319_132 )]
    public SignatureProfile Profile { get; set; }



    /// <summary />
    [GlobalSetup]
    public async Task SetupAsync()
    {
        _key = await SigningKey.CreateAsync( KeyType.EcdsaP256 );
        _xml = Documents.Invoice( 3 );
        _document = Documents.Load( _xml );

        _options = new XmlDigSigOptions()
        {
            Profile = Profile,
            Certificate = _key.Certificate,
            EnvelopedSignaturePlacement = Format == SignatureFormat.Ubl ? new UblExtensionPlacement( "Issuer" ) : null,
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
        var type = Format switch
        {
            SignatureFormat.Enveloping => SignatureType.Enveloping,
            SignatureFormat.Detached => SignatureType.Detached,
            _ => SignatureType.Enveloped,
        };

        return XmlDigSig.SignAsync( type, Documents.Load( _xml ), _key.Provider, _key.Reference, HashAlgorithmName.SHA256, _options );
    }


    /// <summary />
    [Benchmark]
    public bool Verify() => Format switch
    {
        SignatureFormat.Enveloping => XmlDigSig.VerifyEnveloping( _signed, _key.Certificate ).IsValid,
        SignatureFormat.Detached => XmlDigSig.VerifyDetached( _document, _signed, _key.Certificate ).IsValid,
        SignatureFormat.Ubl => XmlDigSig.Verify( _signed, _key.Certificate, _allowed ).IsValid,
        _ => XmlDigSig.Verify( _signed, _key.Certificate ).IsValid,
    };


    /// <summary />
    public enum SignatureFormat
    {
        /// <summary />
        Enveloped,

        /// <summary />
        Enveloping,

        /// <summary />
        Detached,

        /// <summary>
        /// Enveloped in a UBL extension, with its XPath exclusions.
        /// </summary>
        Ubl,
    }
}
