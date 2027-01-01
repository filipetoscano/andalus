using Microsoft.Extensions.DependencyInjection;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests;

/// <summary>
/// Signing and verifying from several threads, which share what an application
/// would: the options, and a document to verify.
/// </summary>
[Collection( nameof( Fixture ) )]
public class ThreadSafetyTests
{
    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;


    /// <summary />
    public ThreadSafetyTests( Fixture fixture )
    {
        _f = fixture;
        _cp = fixture.Services.GetRequiredService<ICryptoProvider>();
    }


    /// <summary>
    /// Each document is different: a signature made over another thread's content
    /// is not valid.
    /// </summary>
    [Theory]
    [InlineData( SignatureType.Enveloped, SignatureProfile.XmlDigSig )]
    [InlineData( SignatureType.Enveloped, SignatureProfile.XadesEn319_132 )]
    [InlineData( SignatureType.Enveloping, SignatureProfile.XadesTs101_903 )]
    [InlineData( SignatureType.Detached, SignatureProfile.XmlDigSig )]
    public void OptionsCanBeShared( SignatureType type, SignatureProfile profile )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var exclusion = XPathExclusion.From( "not( ancestor-or-self::unsigned )" );

        var options = new XmlDigSigOptions()
        {
            Profile = profile,
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
            ReferenceTransforms = [ exclusion.ToTransform(), new XmlDsigC14NTransform() ],
        };

        Run( 1500, i =>
        {
            var doc = Load( $"<root><id>{i}</id></root>" );
            var signed = XmlDigSig.SignAsync( type, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, options ).GetAwaiter().GetResult();

            return Verify( type, doc, Load( signed.OuterXml ), b, exclusion );
        } );
    }


    /// <summary>
    /// The caller's transform is not used itself: several threads doing so fails
    /// only now and then, which the test above could miss.
    /// </summary>
    [Fact]
    public async Task TransformsInOptionsAreCopied()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var transform = new XmlDsigExcC14NTransform( includeComments: false, inclusiveNamespacesPrefixList: "a b" );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( "<root xmlns:a='urn:a' />" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b.Certificate,
            ReferenceTransforms = [ transform ],
        }, cancellationToken: TestContext.Current.CancellationToken );

        // Set once a transform is part of a signature
        Assert.Null( transform.Context );

        // The copy has the same parameters
        Assert.Contains( "PrefixList=\"a b\"", signed.OuterXml );
        Assert.True( XmlDigSig.Verify( signed, b.Certificate ).IsValid );
    }


    /// <summary>
    /// Verifying only reads the document.
    /// </summary>
    [Theory]
    [InlineData( SignatureType.Enveloped )]
    [InlineData( SignatureType.Enveloping )]
    [InlineData( SignatureType.Detached )]
    public async Task DocumentCanBeShared( SignatureType type )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var exclusion = XPathExclusion.From( "not( ancestor-or-self::x:unsigned )", ("x", "urn:x") );
        var doc = Load( "<root><id>1</id></root>" );

        var signed = await XmlDigSig.SignAsync( type, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = SignatureProfile.XadesEn319_132,
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
            ReferenceTransforms = [ exclusion.ToTransform() ],
        }, cancellationToken: TestContext.Current.CancellationToken );

        var shared = Load( signed.OuterXml );
        var original = Load( "<root><id>1</id></root>" );

        Run( 1500, _ => Verify( type, original, shared, b, exclusion ) );

        Assert.Equal( signed.OuterXml, shared.OuterXml );
    }


    /// <summary />
    private static bool Verify( SignatureType type, XmlDocument doc, XmlDocument signed, Fixture.Bundle b, XPathExclusion exclusion )
    {
        return type switch
        {
            SignatureType.Enveloping => XmlDigSig.VerifyEnveloping( signed, b.Certificate, [ exclusion ] ).IsValid,
            SignatureType.Detached => XmlDigSig.VerifyDetached( doc, signed, b.Certificate, [ exclusion ] ).IsValid,
            _ => XmlDigSig.Verify( signed, b.Certificate, [ exclusion ] ).IsValid,
        };
    }


    /// <summary />
    private static void Run( int count, Func<int, bool> action )
    {
        var errors = new ConcurrentBag<string>();

        Parallel.For( 0, count, new ParallelOptions() { MaxDegreeOfParallelism = 8 }, i =>
        {
            try
            {
                if ( action( i ) == false )
                    errors.Add( $"{i}: not valid" );
            }
            catch ( Exception ex )
            {
                errors.Add( ex.ToString() );
            }
        } );

        Assert.Empty( errors );
    }


    /// <summary />
    private static XmlDocument Load( string xml )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( xml );
        return doc;
    }
}
