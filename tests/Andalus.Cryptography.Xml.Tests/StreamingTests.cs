using Andalus.Cryptography.Xml.Internals;
using Microsoft.Extensions.DependencyInjection;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests;

/// <summary>
/// <see cref="StreamingXmlDigSig" />, also against <see cref="XmlDigSig" />.
/// </summary>
[Collection( nameof( Fixture ) )]
public class StreamingTests
{
    /// <summary>
    /// Without carriage returns: see <see cref="CarriageReturns" />.
    /// </summary>
    private static readonly string Xml = """
        <?xml version="1.0" encoding="utf-8" standalone="yes"?>
        <?before data?>
        <!-- comment -->
        <p:root xmlns:p="urn:p" xmlns="urn:d" xmlns:unused="urn:u" p:b="x&#10;y" a="&quot;&lt;">
          <total currency="EUR">100</total><!-- comment -->
          <empty/><notempty></notempty><q xmlns=""/>
          <text>1 &gt; 0 é😀</text><![CDATA[a<b&c]]><?in data?>
        </p:root>
        <?after?>
        """.ReplaceLineEndings( "\n" );

    /// <summary>
    /// Signed document, and certificate, which were made once.
    /// </summary>
    private const string SampleXml = "<root><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignedInfo><CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\" /><SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\" /><Reference URI=\"\"><Transforms><Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\" /><Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\" /></Transforms><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\" /><DigestValue>3HdNlbhP/n9PbMtAlM8MoZEOm6c3X3P4YAkdGzylWmA=</DigestValue></Reference></SignedInfo><SignatureValue>cNYE3+aiKHewKkqHDvewIizcuWeAoNs9jHNlAIQC+DGEsAxlIf0t9jOdjBNd4dddraidr2FxlDA1lCs1AttFaA==</SignatureValue></Signature><total>100</total></root>";
    private const string SampleCertificate = "MIIBZDCCAQqgAwIBAgIILF7kEBdDSqswCgYIKoZIzj0EAwIwHjELMAkGA1UEBhMCUFQxDzANBgNVBAMMBlNhbXBsZTAeFw0yNzAxMDIxMDQ3NDNaFw0yODAxMDIxMDQ3NDNaMB4xCzAJBgNVBAYTAlBUMQ8wDQYDVQQDDAZTYW1wbGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASMfNpMcMzKd90f8V/5zG93FESic9GX9+1jwkIONTpL/cLZnvFgV9xkeDrO4ncjqtYr68/gphT8LQSi3dOQqtcnozIwMDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTQcgSX9PIWdQEsNrk2g2Q8pCP84DAKBggqhkjOPQQDAgNIADBFAiEApo3qy7wLY2Ci/mvpeRRgRxNpVuYOyBCmHomdbRt97WUCIDRwLErNqBmGq33oQWSuoAKIjN7gkBGxsk9jlaqIK5sV";

    private static readonly HashAlgorithmName Sha256 = HashAlgorithmName.SHA256;

    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;


    /// <summary />
    public StreamingTests( Fixture fixture )
    {
        _f = fixture;
        _cp = fixture.Services.GetRequiredService<ICryptoProvider>();
    }


    /// <summary />
    [Fact]
    public async Task SampleIsValid()
    {
        using var certificate = X509CertificateLoader.LoadCertificate( Convert.FromBase64String( SampleCertificate ) );

        AssertValid( await StreamingXmlDigSig.VerifyAsync( Stream( SampleXml ), certificate, cancellationToken: Ct ) );
        Assert.True( XmlDigSig.Verify( Load( SampleXml ), certificate ).IsValid );
    }


    /// <summary>
    /// In a process which did nothing else before: other tests could have registered
    /// algorithms which it needs.
    /// </summary>
    [Fact]
    public async Task SampleIsValidInNewProcess()
    {
        var start = new ProcessStartInfo( "dotnet" ) { RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add( typeof( StreamingTests ).Assembly.Location );
        start.ArgumentList.Add( "-method" );
        start.ArgumentList.Add( $"{typeof( StreamingTests ).FullName}.{nameof( SampleIsValid )}" );

        using var process = Process.Start( start )!;
        var error = process.StandardError.ReadToEndAsync( Ct );
        var output = await process.StandardOutput.ReadToEndAsync( Ct );
        await process.WaitForExitAsync( Ct );

        Assert.True( process.ExitCode == 0, output + await error );
        Assert.Contains( "Total: 1,", output );
    }


    /// <summary />
    public static TheoryData<KeyType, string, SignatureProfile> Cases()
    {
        var data = new TheoryData<KeyType, string, SignatureProfile>();

        foreach ( var profile in Enum.GetValues<SignatureProfile>() )
        {
            data.Add( KeyType.EcdsaP256, "SHA256", profile );
            data.Add( KeyType.EcdsaP384, "SHA384", profile );
            data.Add( KeyType.EcdsaP521, "SHA512", profile );
            data.Add( KeyType.Rsa2048, "SHA256", profile );
        }

        return data;
    }


    /// <summary />
    [Theory]
    [MemberData( nameof( Cases ) )]
    public async Task EnvelopedIsValidForBoth( KeyType keyType, string hash, SignatureProfile profile )
    {
        var b = _f.Get( keyType );
        var signed = await SignAsync( Xml, Options( b, profile ), keyType, hash );

        AssertValid( await VerifyAsync( signed, b ) );
        var result = XmlDigSig.Verify( Load( signed ), b.Certificate );
        Assert.True( result.IsValid, result.Signatures[ 0 ].Error );
        Assert.True( XmlDigSig.VerifyAll( Load( signed ) ) );
    }


    /// <summary />
    [Theory]
    [MemberData( nameof( Cases ) )]
    public async Task DetachedIsValidForBoth( KeyType keyType, string hash, SignatureProfile profile )
    {
        var b = _f.Get( keyType );
        var signature = await SignDetachedAsync( Xml, Options( b, profile ), keyType, hash );

        AssertValid( await VerifyDetachedAsync( Xml, signature, b ) );
        Assert.True( XmlDigSig.VerifyDetached( Load( Xml ), Load( signature ), b.Certificate ).IsValid );

        // Another document
        Assert.False( ( await VerifyDetachedAsync( Xml.Replace( "100", "101" ), signature, b ) ).IsValid );
    }


    /// <summary />
    [Theory]
    [MemberData( nameof( Cases ) )]
    public async Task VerifiesThoseOfXmlDigSig( KeyType keyType, string hash, SignatureProfile profile )
    {
        var b = _f.Get( keyType );

        foreach ( var type in new[] { SignatureType.Enveloped, SignatureType.Detached } )
        {
            var signed = ( await XmlDigSig.SignAsync( type, Load( Xml ), _cp, b.KeyReference, new HashAlgorithmName( hash ), new XmlDigSigOptions()
            {
                Profile = profile,
                Certificate = b.Certificate,
                AddKeyInfo = KeyInfoPart.Certificate,
            }, Ct ) ).OuterXml;

            AssertValid( type == SignatureType.Enveloped ? await VerifyAsync( signed, b ) : await VerifyDetachedAsync( Xml, signed, b ) );
        }
    }


    /// <summary />
    public static TheoryData<XmlCanonicalization, SignatureProfile, string> Canonicalizations()
    {
        var data = new TheoryData<XmlCanonicalization, SignatureProfile, string>();

        string[] all =
        [
            Xml,

            // Inclusive canonicalization of ds:SignedInfo takes these from the document element
            "<r/>",
            "<r xml:lang='pt' xml:space='preserve' xml:base='urn:base' a='1'><x xml:lang='en'/></r>",
            "<r xmlns='urn:d' xmlns:ds='urn:other' xmlns:x='urn:x&amp;&quot;'><x:e/><!-- c --></r>",
            "<d:r xmlns:d='http://www.w3.org/2000/09/xmldsig#' xmlns:xades='urn:other'/>",
        ];

        foreach ( var canonicalization in Enum.GetValues<XmlCanonicalization>() )
        {
            foreach ( var xml in all )
            {
                data.Add( canonicalization, SignatureProfile.XmlDigSig, xml );
                data.Add( canonicalization, SignatureProfile.XadesEn319_132, xml );
            }
        }

        return data;
    }


    /// <summary />
    [Theory]
    [MemberData( nameof( Canonicalizations ) )]
    public async Task AnyCanonicalization( XmlCanonicalization canonicalization, SignatureProfile profile, string xml )
    {
        foreach ( var keyType in new[] { KeyType.EcdsaP256, KeyType.Rsa2048 } )
        {
            var b = _f.Get( keyType );
            var options = Options( b, profile );
            options.Canonicalization = canonicalization;

            var signed = await SignAsync( xml, options, keyType );
            Assert.Contains( canonicalization.ToAlgorithmUrl(), signed );
            AssertValid( await VerifyAsync( signed, b ) );

            var signature = await SignDetachedAsync( xml, options, keyType );
            AssertValid( await VerifyDetachedAsync( xml, signature, b ) );


            /*
             * XmlDigSig does not follow the standard when the document element has
             * attributes such as xml:lang; nor, for detached signatures, when it
             * declares namespaces and canonicalization is inclusive.
             */
            if ( xml.Contains( "xml:" ) == true )
                continue;

            Assert.True( XmlDigSig.Verify( Load( signed ), b.Certificate ).IsValid );

            if ( xml.Contains( "xmlns" ) == false || canonicalization.ToString().Contains( "Exc" ) == true )
                Assert.True( XmlDigSig.VerifyDetached( Load( xml ), Load( signature ), b.Certificate ).IsValid );

            var other = await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( xml ), _cp, b.KeyReference, Sha256, new XmlDigSigOptions()
            {
                Profile = profile,
                Certificate = b.Certificate,
                Canonicalization = canonicalization,
            }, Ct );
            Assert.True( XmlDigSig.Verify( Load( other.OuterXml ), b.Certificate ).IsValid );
            AssertValid( await VerifyAsync( other.OuterXml, b ) );
        }
    }


    /// <summary>
    /// The canonicalization decides which changes to namespaces matter.
    /// </summary>
    [Fact]
    public async Task UnusedNamespaces()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        const string xml = "<r><a/></r>";

        foreach ( var (canonicalization, isValid) in new[] { (XmlCanonicalization.XmlDsigExcC14NTransform, true), (XmlCanonicalization.XmlDsigC14N11Transform, false) } )
        {
            var changed = ( await SignAsync( xml, new() { Canonicalization = canonicalization } ) ).Replace( "<a />", "<a xmlns:unused='urn:u' />" );

            Assert.Contains( "unused", changed );
            Assert.Equal( isValid, ( await VerifyAsync( changed, b ) ).IsValid );
            Assert.Equal( isValid, XmlDigSig.Verify( Load( changed ), b.Certificate ).IsValid );
        }
    }


    /// <summary>
    /// Signed by Java: the signature is within several elements, which declare the same
    /// prefixes and <c>xml</c> attributes with other values, and also signs an object
    /// of its own.
    /// </summary>
    [Theory]
    [InlineData( "JavaC14N" )]
    [InlineData( "JavaC14NWithComments" )]
    [InlineData( "JavaC14N11" )]
    [InlineData( "JavaExcC14N" )]
    [InlineData( "JavaNoTransform" )]
    public async Task SignedByJava( string name )
    {
        using var certificate = X509CertificateLoader.LoadCertificate( Resource( "Java.cer" ) );
        var signed = Encoding.UTF8.GetString( Resource( name + ".xml" ) );

        AssertValid( await StreamingXmlDigSig.VerifyAsync( Stream( signed ), certificate, cancellationToken: Ct ) );

        // The object, the document, and the comment, which is not signed
        foreach ( var (from, to, isValid) in new[] { (">object<", ">other<", false), ("xml:lang=\"fr\"", "xml:lang=\"es\"", false), ("<!-- c -->", "<!-- other -->", true) } )
        {
            var changed = signed.Replace( from, to );
            Assert.NotEqual( signed, changed );
            Assert.Equal( isValid, ( await StreamingXmlDigSig.VerifyAsync( Stream( changed ), certificate, cancellationToken: Ct ) ).IsValid );
        }
    }


    /// <summary>
    /// As other software signs: inclusive, without saying so, over its own context.
    /// </summary>
    [Fact]
    public async Task WithoutCanonicalizationTransform()
    {
        var b = _f.Get( KeyType.Rsa2048 );
        using var key = RSA.Create( 2048 );
        using var certificate = new CertificateRequest( "CN=Other", key, Sha256, RSASignaturePadding.Pkcs1 ).CreateSelfSigned( DateTimeOffset.UtcNow.AddDays( -1 ), DateTimeOffset.UtcNow.AddDays( 1 ) );

        var doc = Load( "<r xmlns='urn:d' xmlns:x='urn:x' xml:lang='pt'><a xmlns:unused='urn:u'/></r>" );
        var signedXml = new SignedXml( doc ) { SigningKey = key };
        signedXml.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigC14NTransformUrl;

        var reference = new Reference( "" );
        reference.AddTransform( new XmlDsigEnvelopedSignatureTransform() );
        signedXml.AddReference( reference );
        signedXml.ComputeSignature();
        doc.DocumentElement!.AppendChild( doc.ImportNode( signedXml.GetXml(), true ) );

        var result = await StreamingXmlDigSig.VerifyAsync( Stream( doc.OuterXml ), certificate, cancellationToken: Ct );
        AssertValid( result );
        Assert.False( ( await StreamingXmlDigSig.VerifyAsync( Stream( doc.OuterXml.Replace( "urn:u", "urn:v" ) ), certificate, cancellationToken: Ct ) ).IsValid );
        Assert.False( ( await VerifyAsync( doc.OuterXml, b ) ).IsValid );
    }


    /// <summary>
    /// Signing only adds the signature.
    /// </summary>
    [Theory]
    [InlineData( null )]
    [InlineData( "<root/>" )]
    [InlineData( "<root></root>" )]
    [InlineData( "\n<!-- no declaration -->\n<root a='1'/>\n" )]
    public async Task DocumentIsNotChanged( string? xml )
    {
        xml ??= Xml;
        var signed = Load( await SignAsync( xml ) );
        var signature = signed.DocumentElement!.FirstChild!;
        Assert.Equal( "Signature", signature.LocalName );
        signed.DocumentElement.RemoveChild( signature );

        var original = Load( xml );
        original.DocumentElement!.IsEmpty = false;
        signed.DocumentElement.IsEmpty = false;

        Assert.Equal( original.OuterXml, signed.OuterXml );
    }


    /// <summary />
    [Fact]
    public async Task OtherEncodings()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var input = new MemoryStream( [ .. Encoding.Unicode.Preamble, .. Encoding.Unicode.GetBytes( "<?xml version='1.0' encoding='utf-16'?><r>é😀</r>" ) ] );
        var output = new MemoryStream();

        await StreamingXmlDigSig.SignEnvelopedAsync( input, output, _cp, b.KeyReference, Sha256, cancellationToken: Ct );
        var signed = Encoding.UTF8.GetString( output.ToArray() );

        Assert.Contains( "encoding=\"utf-8\"", signed );
        AssertValid( await VerifyAsync( signed, b ) );
        Assert.Equal( "é😀", Load( signed ).DocumentElement!.LastChild!.Value );
    }


    /// <summary>
    /// As part of a line ending, they are not content. Written as a reference, they
    /// are: .NET's SignedXml, and so XmlDigSig, sign a line feed in its place,
    /// which is not what the standard says.
    /// </summary>
    [Fact]
    public async Task CarriageReturns()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        var signed = await SignAsync( "<r>\r\n<a>1</a>\r\n</r>" );
        AssertValid( await VerifyAsync( signed, b ) );
        AssertValid( await VerifyAsync( signed.Replace( "\n", "\r\n" ), b ) );
        Assert.True( XmlDigSig.Verify( Load( signed.Replace( "\n", "\r\n" ) ), b.Certificate ).IsValid );

        signed = await SignAsync( "<r a='&#13;'>a&#13;b</r>" );
        AssertValid( await VerifyAsync( signed, b ) );
        Assert.Contains( Convert.ToBase64String( SHA256.HashData( "<r a=\"&#xD;\">a&#xD;b</r>"u8 ) ), signed );
        Assert.Contains( "a&#xD;b", signed );
        Assert.False( ( await VerifyAsync( signed.Replace( "a&#xD;b", "a\nb" ), b ) ).IsValid );
        Assert.False( XmlDigSig.Verify( Load( signed ), b.Certificate ).IsValid );
    }


    /// <summary>
    /// Larger than any buffer, in many elements and in a single text.
    /// </summary>
    [Fact]
    public async Task LargeDocument()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var xml = $"<r>{string.Concat( Enumerable.Range( 0, 20_000 ).Select( i => $"<i id='{i}'>é{i}\r\n</i>" ) )}<t>{new string( '€', 500_000 )}</t><![CDATA[{new string( '<', 200_000 )}]]></r>";

        var signed = await SignAsync( xml );
        AssertValid( await VerifyAsync( signed, b ) );
        Assert.True( XmlDigSig.Verify( Load( signed ), b.Certificate ).IsValid );

        Assert.False( ( await VerifyAsync( signed.Replace( ">é19999\n", ">é19998\n" ), b ) ).IsValid );
    }


    /// <summary>
    /// As the request and response of a web server.
    /// </summary>
    [Fact]
    public async Task StreamsAreOnlyUsedAsynchronously()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var xml = $"<r>{string.Concat( Enumerable.Range( 0, 10_000 ).Select( i => $"<i>{i}</i>" ) )}<t>{new string( 'x', 200_000 )}</t></r>";
        var output = new AsyncOnlyStream( [], canSeek: false );

        // In the middle of a stream, which is left open
        var input = new AsyncOnlyStream( [ 1, 2, 3, .. Encoding.UTF8.GetBytes( xml ) ], canSeek: true ) { Position = 3 };
        await StreamingXmlDigSig.SignEnvelopedAsync( input, output, _cp, b.KeyReference, Sha256, cancellationToken: Ct );
        Assert.True( input.CanRead );

        var content = new AsyncOnlyStream( [], canSeek: false );
        AssertValid( await StreamingXmlDigSig.VerifyAsync( new AsyncOnlyStream( output.ToArray(), canSeek: true ), b.Certificate, content, cancellationToken: Ct ) );
        Assert.Equal( xml, Encoding.UTF8.GetString( content.ToArray() ) );

        var signature = new AsyncOnlyStream( [], canSeek: false );
        await StreamingXmlDigSig.SignDetachedAsync( new AsyncOnlyStream( Encoding.UTF8.GetBytes( xml ), canSeek: false ), signature, _cp, b.KeyReference, Sha256, cancellationToken: Ct );
        AssertValid( await StreamingXmlDigSig.VerifyDetachedAsync( new AsyncOnlyStream( Encoding.UTF8.GetBytes( xml ), canSeek: false ), new AsyncOnlyStream( signature.ToArray(), canSeek: false ), b.Certificate, cancellationToken: Ct ) );
    }


    /// <summary />
    [Fact]
    public async Task InputMustBeSeekable()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var input = new AsyncOnlyStream( Encoding.UTF8.GetBytes( Xml ), canSeek: false );

        await Assert.ThrowsAsync<ArgumentException>( () => StreamingXmlDigSig.SignEnvelopedAsync( input, new MemoryStream(), _cp, b.KeyReference, Sha256, cancellationToken: Ct ) );
        await Assert.ThrowsAsync<ArgumentException>( () => StreamingXmlDigSig.VerifyAsync( input, b.Certificate, cancellationToken: Ct ) );

        var both = new MemoryStream( Encoding.UTF8.GetBytes( Xml ) );
        await Assert.ThrowsAsync<ArgumentException>( () => StreamingXmlDigSig.SignEnvelopedAsync( both, both, _cp, b.KeyReference, Sha256, cancellationToken: Ct ) );
    }


    /// <summary />
    [Theory]
    [InlineData( ">100<", ">101<" )]
    [InlineData( ">100<", ">100<!-- -->000<" )]
    [InlineData( ">100<", "><![CDATA[1]]>100<" )]
    [InlineData( "currency=\"EUR\"", "currency=\"USD\"" )]
    [InlineData( "<empty />", "<empty /><extra />" )]
    [InlineData( "<empty />", "" )]
    [InlineData( "xmlns=\"urn:d\" xmlns:unused", "xmlns=\"urn:other\" xmlns:unused" )]
    [InlineData( "<?in data?>", "<?in other?>" )]
    [InlineData( "<?after?>", "<?after x?>" )]
    public async Task ChangedDocumentIsNotValid( string from, string to )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignAsync( Xml, Options( b, SignatureProfile.XadesEn319_132 ) );
        var changed = signed.Replace( from, to );

        Assert.NotEqual( signed, changed );
        Assert.False( ( await VerifyAsync( changed, b ) ).IsValid );
    }


    /// <summary>
    /// In the signature itself: each is invalid for <see cref="XmlDigSig" /> too.
    /// </summary>
    [Theory]
    [InlineData( "<DigestValue>", "<DigestValue>AAAA" )]
    [InlineData( "<SignatureValue>", "<SignatureValue>AAAA" )]
    [InlineData( "<SignatureValue>", "<SignatureValue>!" )]
    [InlineData( "<SigningTime>", "<SigningTime>1" )]
    [InlineData( "xmlenc#sha256", "xmlenc#sha512" )]
    [InlineData( "ecdsa-sha256", "hmac-sha256" )]
    [InlineData( "<Reference URI=\"\">", "<Reference>" )]
    [InlineData( "Target=\"#", "Target=\"#x" )]
    public async Task ChangedSignatureIsNotValid( string from, string to )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = ( await SignAsync( Xml, Options( b, SignatureProfile.XadesEn319_132 ) ) ).Replace( "xades:SigningTime", "SigningTime" );

        if ( from != "<SigningTime>" )
            signed = signed.Replace( "SigningTime", "xades:SigningTime" );

        var changed = signed.Replace( from, to );
        Assert.NotEqual( signed, changed );

        Assert.False( ( await VerifyAsync( changed, b ) ).IsValid );
        Assert.False( XmlDigSig.Verify( Load( changed ), b.Certificate ).IsValid );
    }


    /// <summary />
    [Fact]
    public async Task OtherCertificateIsNotValid()
    {
        var signed = await SignAsync( Xml );

        Assert.False( ( await VerifyAsync( signed, _f.Get( KeyType.EcdsaP384 ) ) ).IsValid );
        Assert.False( ( await VerifyAsync( signed, _f.Get( KeyType.Rsa2048 ) ) ).IsValid );
    }


    /// <summary />
    [Fact]
    public async Task UnsignedIsNotValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        foreach ( var result in new[] { await VerifyAsync( Xml, b ), await VerifyDetachedAsync( Xml, Xml, b ) } )
        {
            Assert.False( result.HasSignatures );
            Assert.False( result.IsValid );
            Assert.Empty( result.Signatures );
        }
    }


    /// <summary>
    /// A signature of something else, which is valid, says nothing of the document.
    /// </summary>
    [Fact]
    public async Task SignatureOfOtherContentIsNotValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var enveloping = await XmlDigSig.SignAsync( SignatureType.Enveloping, Load( Xml ), _cp, b.KeyReference, Sha256, cancellationToken: Ct );

        var result = await VerifyAsync( $"<root>{enveloping.DocumentElement!.OuterXml}<total>1</total></root>", b );
        Assert.False( result.IsValid );
        Assert.Contains( "does not sign the document", result.Signatures[ 0 ].Error );

        // One of another document, next to one of this
        var other = Load( await SignAsync( "<other/>" ) ).DocumentElement!.FirstChild!.OuterXml;
        var signed = await SignAsync( $"<root>{other}</root>" );
        result = await VerifyAsync( signed, b );

        Assert.False( result.IsValid );
        Assert.Equal( [ true, false ], result.Signatures.Select( x => x.IsValid ) );
    }


    /// <summary>
    /// Content can be added inside a signature without breaking it: it must not be
    /// in what the caller reads.
    /// </summary>
    [Fact]
    public async Task SignedContentHasNoSignature()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = ( await SignAsync( Xml ) ).Replace( "</Signature>", "<Object><total>999</total></Object></Signature>" );
        var content = new MemoryStream();

        AssertValid( await StreamingXmlDigSig.VerifyAsync( Stream( signed ), b.Certificate, content, cancellationToken: Ct ) );

        var expected = XmlDigSig.Verify( Load( signed ), b.Certificate ).Signatures[ 0 ].SignedDocument!;
        var actual = Load( Encoding.UTF8.GetString( content.ToArray() ) );

        Assert.Equal( expected.OuterXml, actual.OuterXml );
        Assert.DoesNotContain( "999", actual.OuterXml );
        Assert.Contains( "100", actual.OuterXml );
    }


    /// <summary />
    [Fact]
    public async Task SignedContentIsNotWrittenForForgedSignature()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = ( await SignAsync( Xml ) ).Replace( "<SignatureValue>", "<SignatureValue>AAAA" );
        var content = new MemoryStream();

        Assert.False( ( await StreamingXmlDigSig.VerifyAsync( Stream( signed ), b.Certificate, content, cancellationToken: Ct ) ).IsValid );
        Assert.Equal( 0, content.Length );
    }


    /// <summary>
    /// Each of two signatures leaves out only itself, so none can sign the other
    /// unless made over it: as for <see cref="XmlDigSig" />.
    /// </summary>
    [Fact]
    public async Task SignedTwice()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignAsync( await SignAsync( Xml ) );

        var result = await VerifyAsync( signed, b );
        var expected = XmlDigSig.Verify( Load( signed ), b.Certificate );

        Assert.Equal( [ true, false ], result.Signatures.Select( x => x.IsValid ) );
        Assert.Equal( expected.Signatures.Select( x => x.IsValid ), result.Signatures.Select( x => x.IsValid ) );
        Assert.False( result.IsValid );
    }


    /// <summary>
    /// Rather than being reported as if the document had been changed.
    /// </summary>
    [Fact]
    public async Task UnsupportedSignaturesAreReported()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        XmlDigSigOptions[] all =
        [
            new() { ReferenceTransforms = [ XPathExclusion.From( "not( ancestor-or-self::total[ 1 ] )" ).ToTransform() ] },
            new() { ReferenceTransforms = [ new XmlDsigExcC14NTransform( false, "p" ) ] },
            new() { ReferenceTransforms = [ new XmlDsigC14NTransform() ] },
        ];

        foreach ( var options in all )
        {
            var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( Xml ), _cp, b.KeyReference, Sha256, options, Ct );
            var result = await StreamingXmlDigSig.VerifyAsync( Stream( signed.OuterXml ), b.Certificate, allowedXPaths: [ XPathExclusion.From( "not( ancestor-or-self::total[ 1 ] )" ) ], cancellationToken: Ct );

            Assert.False( result.IsValid );
            Assert.Contains( "not supported when streaming", result.Signatures[ 0 ].Error );
        }
    }


    /// <summary />
    [Fact]
    public async Task SignaturesAreLimited()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        const string open = "<Signature xmlns='http://www.w3.org/2000/09/xmldsig#'>";

        string[] all =
        [
            $"<r>{string.Concat( Enumerable.Repeat( open + "</Signature>", SignatureCollector.MaxSignatures + 1 ) )}</r>",
            $"<r>{open}{new string( 'x', SignatureCollector.MaxLength )}</Signature></r>",
            $"<r>{open}{string.Concat( Enumerable.Repeat( "<a>", 100_000 ) )}{string.Concat( Enumerable.Repeat( "</a>", 100_000 ) )}</Signature></r>",
        ];

        foreach ( var xml in all )
        {
            var result = await VerifyAsync( xml, b );

            Assert.False( result.IsValid );
            Assert.Contains( "more than", result.Error );
        }

        Assert.NotNull( ( await VerifyAsync( $"<r>{open}</Signature></r>", b ) ).Signatures[ 0 ].Error );
    }


    /// <summary />
    [Theory]
    [InlineData( "<!DOCTYPE r [ <!ATTLIST r a CDATA 'x'> ]><r/>" )]
    [InlineData( "<r>" )]
    [InlineData( "" )]
    [InlineData( "<r/><r/>" )]
    public async Task InvalidDocumentThrows( string xml )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signature = await SignDetachedAsync( "<r/>" );

        await Assert.ThrowsAsync<XmlException>( () => SignAsync( xml ) );
        await Assert.ThrowsAsync<XmlException>( () => SignDetachedAsync( xml ) );
        await Assert.ThrowsAsync<XmlException>( () => VerifyAsync( xml, b ) );
        await Assert.ThrowsAsync<XmlException>( () => VerifyDetachedAsync( xml, signature, b ) );
        await Assert.ThrowsAsync<XmlException>( () => VerifyDetachedAsync( "<r/>", xml, b ) );
    }


    /// <summary />
    [Fact]
    public async Task InvalidOptionsThrow()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        await Assert.ThrowsAsync<InvalidOperationException>( () => SignAsync( Xml, new() { Profile = SignatureProfile.XadesEn319_132 } ) );
        await Assert.ThrowsAsync<InvalidOperationException>( () => SignAsync( Xml, new() { AddKeyInfo = KeyInfoPart.Certificate } ) );
        await Assert.ThrowsAsync<NotSupportedException>( () => SignAsync( Xml, hash: "SHA1" ) );

        // The id must be free, as for XmlDigSig
        var options = Options( b, SignatureProfile.XadesEn319_132 );
        options.PropertiesId = "props";
        await Assert.ThrowsAsync<ArgumentException>( () => SignAsync( "<r><a Id='props'/></r>", options ) );
        Assert.Contains( "Id=\"props\"", await SignAsync( "<r Id='other'/>", options ) );
    }


    /// <summary />
    [Fact]
    public async Task CanBeCancelled()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>( () => StreamingXmlDigSig.SignEnvelopedAsync( Stream( Xml ), new MemoryStream(), _cp, b.KeyReference, Sha256, cancellationToken: cts.Token ) );
        await Assert.ThrowsAnyAsync<OperationCanceledException>( () => StreamingXmlDigSig.VerifyAsync( Stream( Xml ), b.Certificate, cancellationToken: cts.Token ) );
    }


    /// <summary />
    private static CancellationToken Ct => TestContext.Current.CancellationToken;


    /// <summary />
    private static byte[] Resource( string name )
    {
        using var resx = typeof( StreamingTests ).Assembly.GetManifestResourceStream( "Andalus.Cryptography.Xml.Tests.Resources." + name )!;
        var content = new MemoryStream();
        resx.CopyTo( content );

        return content.ToArray();
    }


    /// <summary />
    private static MemoryStream Stream( string xml ) => new( Encoding.UTF8.GetBytes( xml ) );


    /// <summary />
    private static StreamingXmlDigSigOptions Options( Fixture.Bundle b, SignatureProfile profile ) => new()
    {
        Profile = profile,
        Certificate = b.Certificate,
        AddKeyInfo = KeyInfoPart.Certificate | KeyInfoPart.SubjectName | KeyInfoPart.Issuer,
    };


    /// <summary />
    private async Task<string> SignAsync( string xml, StreamingXmlDigSigOptions? options = null, KeyType keyType = KeyType.EcdsaP256, string hash = "SHA256" )
    {
        var output = new MemoryStream();
        await StreamingXmlDigSig.SignEnvelopedAsync( Stream( xml ), output, _cp, _f.Get( keyType ).KeyReference, new HashAlgorithmName( hash ), options, Ct );

        return Encoding.UTF8.GetString( output.ToArray() );
    }


    /// <summary />
    private async Task<string> SignDetachedAsync( string xml, StreamingXmlDigSigOptions? options = null, KeyType keyType = KeyType.EcdsaP256, string hash = "SHA256" )
    {
        var output = new MemoryStream();
        await StreamingXmlDigSig.SignDetachedAsync( Stream( xml ), output, _cp, _f.Get( keyType ).KeyReference, new HashAlgorithmName( hash ), options, Ct );

        return Encoding.UTF8.GetString( output.ToArray() );
    }


    /// <summary />
    private static Task<StreamingVerifyResult> VerifyAsync( string xml, Fixture.Bundle b )
    {
        return StreamingXmlDigSig.VerifyAsync( Stream( xml ), b.Certificate, cancellationToken: Ct );
    }


    /// <summary />
    private static Task<StreamingVerifyResult> VerifyDetachedAsync( string xml, string signature, Fixture.Bundle b )
    {
        return StreamingXmlDigSig.VerifyDetachedAsync( Stream( xml ), Stream( signature ), b.Certificate, cancellationToken: Ct );
    }


    /// <summary />
    private static void AssertValid( StreamingVerifyResult result )
    {
        Assert.True( result.IsValid, result.Error ?? result.Signatures.FirstOrDefault()?.Error ?? "Not valid" );
        Assert.Null( Assert.Single( result.Signatures ).Error );
    }


    /// <summary />
    private static XmlDocument Load( string xml )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( xml );

        return doc;
    }


    /// <summary />
    private sealed class AsyncOnlyStream( byte[] content, bool canSeek ) : Stream
    {
        private readonly MemoryStream _inner = Create( content );

        private static MemoryStream Create( byte[] content )
        {
            var stream = new MemoryStream();
            stream.Write( content );
            stream.Position = 0;

            return stream;
        }

        public byte[] ToArray() => _inner.ToArray();
        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => canSeek;
        public override bool CanWrite => true;
        public override long Length => canSeek ? _inner.Length : throw new NotSupportedException();
        public override long Position
        {
            get => canSeek ? _inner.Position : throw new NotSupportedException();
            set => _inner.Position = canSeek ? value : throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync( Memory<byte> buffer, CancellationToken cancellationToken = default ) => _inner.ReadAsync( buffer, cancellationToken );
        public override Task<int> ReadAsync( byte[] buffer, int offset, int count, CancellationToken cancellationToken ) => _inner.ReadAsync( buffer, offset, count, cancellationToken );
        public override ValueTask WriteAsync( ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default ) => _inner.WriteAsync( buffer, cancellationToken );
        public override Task FlushAsync( CancellationToken cancellationToken ) => Task.CompletedTask;

        public override int Read( byte[] buffer, int offset, int count ) => throw new InvalidOperationException( "Synchronous read." );
        public override void Write( byte[] buffer, int offset, int count ) => throw new InvalidOperationException( "Synchronous write." );
        public override void Flush() => throw new InvalidOperationException( "Synchronous flush." );
        public override long Seek( long offset, SeekOrigin origin ) => throw new NotSupportedException();
        public override void SetLength( long value ) => throw new NotSupportedException();
    }
}
