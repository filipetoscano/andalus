using Andalus.Cryptography.Xml.Placements;
using Microsoft.Extensions.DependencyInjection;
using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Xml;

namespace Andalus.Cryptography.Xml.Tests;

/// <summary>
/// Failure paths of verification, and inputs which signing must reject.
/// </summary>
[Collection( nameof( Fixture ) )]
public class VerifyTests
{
    private readonly Fixture _f;
    private readonly ICryptoProvider _cp;
    private static readonly XmlNamespaceManager Ns = XmlNs.CreateManager();


    /// <summary />
    public VerifyTests( Fixture fixture )
    {
        _f = fixture;
        _cp = fixture.Services.GetRequiredService<ICryptoProvider>();
    }


    /// <summary />
    [Fact]
    public void UnsignedDocumentIsNotValid()
    {
        var doc = Load( "<root><data /></root>" );
        var cert = _f.Get( KeyType.EcdsaP256 ).Certificate;

        Assert.False( XmlDigSig.VerifyAll( doc ) );
        Assert.False( XmlDigSig.VerifyAll( doc, cert ) );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.Rsa2048 )]
    public async Task TamperedContentIsNotValid( KeyType keyType )
    {
        var b = _f.Get( keyType );
        var signed = await SignEnvelopedAsync( b );

        signed.SelectSingleNode( "/root/data" )!.InnerText = "tampered";

        Assert.False( XmlDigSig.VerifyAll( signed ) );
        Assert.False( XmlDigSig.VerifyAll( signed, b.Certificate ) );

        var result = XmlDigSig.Verify( signed, b.Certificate );
        Assert.True( result.HasSignatures );
        Assert.False( result.IsValid );
        Assert.False( Assert.Single( result.Signatures ).IsValid );
    }


    /// <summary />
    [Fact]
    public async Task WrongCertificateIsNotValid()
    {
        var signer = _f.Get( KeyType.Rsa2048 );
        var other = _f.Get( KeyType.Rsa3072 );
        var signed = await SignEnvelopedAsync( signer );

        Assert.True( XmlDigSig.VerifyAll( signed, signer.Certificate ) );
        Assert.False( XmlDigSig.VerifyAll( signed, other.Certificate ) );
    }


    /// <summary />
    [Fact]
    public async Task DetachedVerifyFailurePaths()
    {
        var signer = _f.Get( KeyType.EcdsaP256 );
        var other = _f.Get( KeyType.EcdsaSecp256k1 );
        var doc = Load( "<root><data>value</data></root>" );

        var signature = await XmlDigSig.SignAsync( SignatureType.Detached, doc, _cp, signer.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions(), cancellationToken: TestContext.Current.CancellationToken );

        Assert.True( XmlDigSig.VerifyDetached( doc, signature, signer.Certificate ).IsValid );
        Assert.False( XmlDigSig.VerifyDetached( doc, signature, other.Certificate ).IsValid );
        Assert.False( XmlDigSig.VerifyDetached( doc, new XmlDocument() { PreserveWhitespace = true } ).IsValid );
        Assert.False( XmlDigSig.VerifyDetached( doc, new XmlDocument() { PreserveWhitespace = true }, signer.Certificate ).IsValid );
    }


    /// <summary />
    [Fact]
    public async Task ResultExposesReferenceAndDigest()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignEnvelopedAsync( b );

        var sig = Assert.Single( XmlDigSig.Verify( signed ).Signatures );

        Assert.Equal( "", sig.RefUri );
        Assert.Equal( 32, Convert.FromBase64String( sig.DigestValue ).Length );
    }


    /// <summary />
    [Fact]
    public async Task FirstChildPlacementPrependsSignature()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var doc = Load( "<root><data>value</data></root>" );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            EnvelopedSignaturePlacement = new FirstChildPlacement(),
        }, cancellationToken: TestContext.Current.CancellationToken );

        Assert.Equal( "Signature", signed.DocumentElement!.FirstChild!.LocalName );
        Assert.True( XmlDigSig.VerifyAll( signed, b.Certificate ) );
    }


    /// <summary />
    [Fact]
    public async Task PlacementRejectsSignatureFromAnotherDocument()
    {
        var doc = Load( "<root />" );
        var foreign = Load( "<Signature />" ).DocumentElement!;

        Assert.Throws<ArgumentException>( () => new FirstChildPlacement().PlaceSignature( doc, foreign ) );
        Assert.Throws<ArgumentException>( () => new LastChildPlacement().PlaceSignature( doc, foreign ) );
    }


    /// <summary />
    [Theory]
    [InlineData( SignatureProfile.XadesTs101_903 )]
    [InlineData( SignatureProfile.XadesEn319_132 )]
    public async Task XadesRequiresCertificate( SignatureProfile profile )
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        await Assert.ThrowsAsync<InvalidOperationException>( () => XmlDigSig.SignAsync( SignatureType.Enveloped, Load( "<root />" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = profile,
        }, cancellationToken: TestContext.Current.CancellationToken ) );
    }


    /// <summary />
    [Fact]
    public async Task KeyInfoRequiresCertificate()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        await Assert.ThrowsAsync<InvalidOperationException>( () => XmlDigSig.SignAsync( SignatureType.Enveloped, Load( "<root />" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            AddKeyInfo = KeyInfoPart.Certificate,
        }, cancellationToken: TestContext.Current.CancellationToken ) );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.Rsa2048 )]
    public async Task UnsupportedHashIsRejected( KeyType keyType )
    {
        var b = _f.Get( keyType );

        await Assert.ThrowsAsync<NotSupportedException>( () => XmlDigSig.SignAsync( SignatureType.Enveloped, Load( "<root />" ), _cp, b.KeyReference, HashAlgorithmName.MD5, cancellationToken: TestContext.Current.CancellationToken ) );
    }


    /// <summary />
    [Fact]
    public async Task UnknownSignatureTypeIsRejected()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>( () => XmlDigSig.SignAsync( (SignatureType) 99, Load( "<root />" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, cancellationToken: TestContext.Current.CancellationToken ) );
    }


    /// <summary>
    /// An enveloping signature signs its own ds:Object: copied into another
    /// document, it is still valid, but vouches for nothing in that document.
    /// </summary>
    [Fact]
    public async Task EnvelopingSignatureCopiedIntoDocumentIsNotValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var enveloping = await SignEnvelopingAsync( b, "<order><amount>10</amount></order>" );

        var forged = Load( "<order><amount>1000000</amount></order>" );
        forged.DocumentElement!.AppendChild( forged.ImportNode( enveloping.DocumentElement!, true ) );

        Assert.False( XmlDigSig.Verify( forged, b.Certificate ).IsValid );
        Assert.False( XmlDigSig.Verify( forged ).IsValid );
        Assert.False( XmlDigSig.VerifyAll( forged, b.Certificate ) );
        Assert.False( XmlDigSig.VerifyAll( forged ) );
    }


    /// <summary>
    /// A detached signature must sign the document it is checked against.
    /// </summary>
    [Fact]
    public async Task EnvelopingSignatureIsNotADetachedSignature()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var enveloping = await SignEnvelopingAsync( b, "<order><amount>10</amount></order>" );
        var unrelated = Load( "<anything>else</anything>" );

        Assert.False( XmlDigSig.VerifyDetached( unrelated, enveloping, b.Certificate ).IsValid );
        Assert.False( XmlDigSig.VerifyDetached( unrelated, enveloping ).IsValid );
    }


    /// <summary />
    [Fact]
    public async Task EnvelopedSignatureIsNotEnveloping()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignEnvelopedAsync( b );

        var result = XmlDigSig.VerifyEnveloping( signed, b.Certificate );

        Assert.False( result.IsValid );
        Assert.True( result.HasSignatures );
        Assert.Empty( result.Signatures );
    }


    /// <summary />
    [Fact]
    public void UnsignedDocumentIsNotEnveloping()
    {
        var result = XmlDigSig.VerifyEnveloping( Load( "<root />" ) );

        Assert.False( result.IsValid );
        Assert.False( result.HasSignatures );
    }


    /// <summary>
    /// A ds:Object added to a valid enveloping signature leaves it valid: the
    /// signed content is the referenced object, not whichever comes first.
    /// </summary>
    [Fact]
    public async Task AddedObjectIsNotSignedContent()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignEnvelopingAsync( b, "<order><amount>10</amount></order>" );

        var fake = signed.CreateElement( "Object", XmlNs.DigSig );
        fake.InnerXml = "<order><amount>1000000</amount></order>";
        signed.DocumentElement!.InsertBefore( fake, signed.SelectSingleNode( "/ds:Signature/ds:Object", Ns ) );

        var result = XmlDigSig.VerifyEnveloping( signed, b.Certificate );

        Assert.True( result.IsValid );
        Assert.Equal( "10", Assert.Single( result.Signatures ).SignedObject!.InnerText );
    }


    /// <summary />
    [Fact]
    public async Task TamperedEnvelopingContentIsNotValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignEnvelopingAsync( b, "<order><amount>10</amount></order>" );

        signed.SelectSingleNode( "//amount" )!.InnerText = "1000000";

        var result = XmlDigSig.VerifyEnveloping( signed, b.Certificate );

        Assert.False( result.IsValid );
        Assert.Null( Assert.Single( result.Signatures ).SignedObject );
    }


    /// <summary>
    /// Without a trusted certificate, the result says which certificate from
    /// the document verified the signature, so the caller can check it.
    /// </summary>
    [Fact]
    public async Task ResultReportsCertificateWhichVerified()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignEnvelopedAsync( b );

        var embedded = Assert.Single( XmlDigSig.Verify( signed ).Signatures );
        Assert.Equal( b.Certificate.Thumbprint, embedded.Certificate?.Thumbprint );
        Assert.Equal( b.Certificate.Subject, embedded.CertificateSubject );

        var trusted = Assert.Single( XmlDigSig.Verify( signed, b.Certificate ).Signatures );
        Assert.Same( b.Certificate, trusted.Certificate );

        signed.SelectSingleNode( "/root/data" )!.InnerText = "tampered";
        Assert.Null( Assert.Single( XmlDigSig.Verify( signed ).Signatures ).Certificate );
    }


    /// <summary>
    /// The default canonicalization is the same with or without options.
    /// </summary>
    [Theory]
    [InlineData( SignatureType.Enveloped, false )]
    [InlineData( SignatureType.Enveloped, true )]
    [InlineData( SignatureType.Enveloping, false )]
    [InlineData( SignatureType.Enveloping, true )]
    [InlineData( SignatureType.Detached, false )]
    [InlineData( SignatureType.Detached, true )]
    public async Task DefaultCanonicalizationIsExclusive( SignatureType signatureType, bool withOptions )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var doc = Load( "<root><data>value</data></root>" );

        var signed = await XmlDigSig.SignAsync( signatureType, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, withOptions == true ? new XmlDigSigOptions() : null, cancellationToken: TestContext.Current.CancellationToken );

        Assert.Equal( SignedXml.XmlDsigExcC14NTransformUrl, signed.SelectSingleNode( "//ds:SignedInfo/ds:CanonicalizationMethod/@Algorithm", Ns )!.Value );
        Assert.Equal( SignedXml.XmlDsigExcC14NTransformUrl, signed.SelectSingleNode( "//ds:SignedInfo/ds:Reference[1]/ds:Transforms/ds:Transform[last()]/@Algorithm", Ns )!.Value );

        var isValid = signatureType switch
        {
            SignatureType.Enveloping => XmlDigSig.VerifyEnveloping( signed, b.Certificate ).IsValid,
            SignatureType.Detached => XmlDigSig.VerifyDetached( doc, signed, b.Certificate ).IsValid,
            _ => XmlDigSig.VerifyAll( signed, b.Certificate ),
        };

        Assert.True( isValid );
    }


    /// <summary>
    /// A malformed signature in untrusted input is not valid: verification
    /// reports why, and does not throw.
    /// </summary>
    [Theory]
    [InlineData( "empty SignedInfo" )]
    [InlineData( "no SignatureValue" )]
    [InlineData( "SignatureValue not base64" )]
    [InlineData( "unknown SignatureMethod" )]
    [InlineData( "unknown transform" )]
    [InlineData( "DigestValue not base64" )]
    [InlineData( "no DigestValue" )]
    [InlineData( "certificate not base64" )]
    [InlineData( "certificate garbage" )]
    [InlineData( "XPath canonicalization" )]
    [InlineData( "ambiguous reference" )]
    public async Task MalformedSignatureIsNotValid( string malformation )
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        foreach ( var withCertificate in new[] { true, false } )
        {
            var signed = await SignEnvelopedAsync( b );
            Break( signed, malformation );

            var result = withCertificate == true ? XmlDigSig.Verify( signed, b.Certificate ) : XmlDigSig.Verify( signed );
            var sig = Assert.Single( result.Signatures );

            Assert.False( result.IsValid );
            Assert.False( sig.IsValid );
            Assert.NotNull( sig.Error );
            Assert.Null( sig.Certificate );

            Assert.False( withCertificate == true ? XmlDigSig.VerifyAll( signed, b.Certificate ) : XmlDigSig.VerifyAll( signed ) );
        }
    }


    /// <summary />
    [Fact]
    public async Task MalformedEnvelopingAndDetachedSignaturesAreNotValid()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        var enveloping = await SignEnvelopingAsync( b, "<root><data>value</data></root>" );
        Break( enveloping, "SignatureValue not base64" );

        var result = XmlDigSig.VerifyEnveloping( enveloping, b.Certificate );
        Assert.False( result.IsValid );
        Assert.NotNull( Assert.Single( result.Signatures ).Error );

        var doc = Load( "<root><data>value</data></root>" );
        var detached = await XmlDigSig.SignAsync( SignatureType.Detached, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions(), cancellationToken: TestContext.Current.CancellationToken );
        Break( detached, "unknown SignatureMethod" );

        Assert.False( XmlDigSig.VerifyDetached( doc, detached, b.Certificate ).IsValid );
        Assert.False( XmlDigSig.VerifyDetached( doc, detached ).IsValid );
    }


    /// <summary />
    [Fact]
    public async Task CheckedSignatureHasNoError()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignEnvelopedAsync( b );

        Assert.Null( Assert.Single( XmlDigSig.Verify( signed, b.Certificate ).Signatures ).Error );

        // Not valid, but well-formed: checked, so no error
        signed.SelectSingleNode( "/root/data" )!.InnerText = "tampered";
        var tampered = Assert.Single( XmlDigSig.Verify( signed, b.Certificate ).Signatures );

        Assert.False( tampered.IsValid );
        Assert.Null( tampered.Error );
    }


    /// <summary>
    /// XML-DSig allows a reference without URI: it is reported, not a crash.
    /// </summary>
    [Fact]
    public async Task ReferenceWithoutUriIsReported()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignEnvelopedAsync( b );

        ( (XmlElement) signed.SelectSingleNode( "//ds:Reference", Ns )! ).RemoveAttribute( "URI" );

        var result = XmlDigSig.Verify( signed, b.Certificate );
        var sig = Assert.Single( result.Signatures );

        Assert.False( result.IsValid );
        Assert.Equal( "", sig.RefUri );
        Assert.Null( Assert.Single( sig.References ).Uri );

        // The CLI serializes results as JSON
        var json = System.Text.Json.JsonSerializer.Serialize( result );
        Assert.Contains( "\"RefUri\":\"\"", json );
    }


    /// <summary />
    [Fact]
    public async Task AllReferencesAreReported()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( "<root><data>value</data></root>" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = SignatureProfile.XadesTs101_903,
            Certificate = b.Certificate,
            PropertiesId = "props",
        }, cancellationToken: TestContext.Current.CancellationToken );

        var sig = Assert.Single( XmlDigSig.Verify( signed, b.Certificate ).Signatures );

        Assert.Equal( new string?[] { "", "#props" }, sig.References.Select( x => x.Uri ) );
        Assert.All( sig.References, x => Assert.Equal( 32, Convert.FromBase64String( x.DigestValue ).Length ) );
        Assert.Equal( "", sig.RefUri );
    }


    /// <summary>
    /// A fixed PropertiesId already used in the document would be digested
    /// instead of xades:SignedProperties, and appear twice in the result:
    /// signing refuses it, leaving the document unchanged.
    /// </summary>
    [Theory]
    [InlineData( SignatureType.Enveloped, SignatureProfile.XadesTs101_903 )]
    [InlineData( SignatureType.Enveloping, SignatureProfile.XadesTs101_903 )]
    [InlineData( SignatureType.Detached, SignatureProfile.XadesTs101_903 )]
    [InlineData( SignatureType.Enveloped, SignatureProfile.XadesEn319_132 )]
    [InlineData( SignatureType.Enveloping, SignatureProfile.XadesEn319_132 )]
    [InlineData( SignatureType.Detached, SignatureProfile.XadesEn319_132 )]
    public async Task PropertiesIdInUseIsRejected( SignatureType signatureType, SignatureProfile profile )
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        foreach ( var attribute in new[] { "Id", "id", "ID" } )
        {
            var doc = Load( $"<root><data {attribute}='props'>value</data></root>" );
            var before = doc.OuterXml;

            var ex = await Assert.ThrowsAsync<ArgumentException>( () => XmlDigSig.SignAsync( signatureType, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
            {
                Profile = profile,
                Certificate = b.Certificate,
                PropertiesId = "props",
            }, cancellationToken: TestContext.Current.CancellationToken ) );

            Assert.Contains( "'props'", ex.Message );
            Assert.Equal( before, doc.OuterXml );
        }
    }


    /// <summary>
    /// Ids must be unique in a document: each signature needs its own.
    /// </summary>
    [Fact]
    public async Task SecondSignatureNeedsItsOwnPropertiesId()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        Task<XmlDocument> SignAsync( XmlDocument doc, string id ) => XmlDigSig.SignAsync( SignatureType.Enveloped, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = SignatureProfile.XadesTs101_903,
            Certificate = b.Certificate,
            PropertiesId = id,
        }, cancellationToken: TestContext.Current.CancellationToken );

        var signed = await SignAsync( Load( "<root><data>value</data></root>" ), "props" );
        Assert.True( XmlDigSig.Verify( signed, b.Certificate ).IsValid );

        await Assert.ThrowsAsync<ArgumentException>( () => SignAsync( signed, "props" ) );

        await SignAsync( signed, "props-2" );
        Assert.Equal( 2, signed.SelectNodes( "//ds:Signature", Ns )!.Count );
    }


    /// <summary>
    /// Only a fixed PropertiesId is checked: generated ones are unique, and an
    /// id in the document is no concern of a plain XML signature.
    /// </summary>
    [Theory]
    [InlineData( SignatureProfile.XadesTs101_903, null )]
    [InlineData( SignatureProfile.XmlDigSig, "props" )]
    public async Task UnfixedPropertiesIdIsNotChecked( SignatureProfile profile, string? propertiesId )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var doc = Load( "<root><data Id='props'>value</data></root>" );

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, doc, _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = profile,
            Certificate = b.Certificate,
            PropertiesId = propertiesId,
        }, cancellationToken: TestContext.Current.CancellationToken );

        Assert.True( XmlDigSig.Verify( signed, b.Certificate ).IsValid );
    }


    /// <summary>
    /// A caller's changes to its namespace manager are not seen by other code,
    /// such as the library's own queries.
    /// </summary>
    [Fact]
    public async Task NamespaceManagerIsNotShared()
    {
        var mine = XmlNs.CreateManager();
        mine.RemoveNamespace( "ds", XmlNs.DigSig );
        mine.AddNamespace( "ds", "urn:other" );

        Assert.NotSame( mine, XmlNs.CreateManager() );
        Assert.Equal( XmlNs.DigSig, XmlNs.CreateManager().LookupNamespace( "ds" ) );

        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignEnvelopedAsync( b );

        Assert.True( XmlDigSig.IsSigned( signed ) );
        Assert.True( XmlDigSig.Verify( signed, b.Certificate ).IsValid );
    }


    /// <summary>
    /// Elements added inside the signature leave it valid, since a signature
    /// does not sign itself: they must not be in the signed document.
    /// </summary>
    [Theory]
    [InlineData( SignatureProfile.XmlDigSig, "ds:Object" )]
    [InlineData( SignatureProfile.XmlDigSig, "ds:KeyInfo" )]
    [InlineData( SignatureProfile.XmlDigSig, "ds:KeyInfo/ds:X509Data" )]
    [InlineData( SignatureProfile.XadesTs101_903, "ds:Object" )]
    [InlineData( SignatureProfile.XadesEn319_132, "ds:KeyInfo" )]
    public async Task ContentAddedToSignatureIsNotInSignedDocument( SignatureProfile profile, string parent )
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignEnvelopedAsync( b, new FirstChildPlacement(), profile );
        var signature = signed.SelectSingleNode( "//ds:Signature", Ns )!;

        var target = parent == "ds:Object"
            ? signature.AppendChild( signed.CreateElement( "ds", "Object", XmlNs.DigSig ) )!
            : signature.SelectSingleNode( parent, Ns )!;

        var fake = signed.CreateElement( "data" );
        fake.InnerText = "fake";
        target.AppendChild( fake );

        // What a caller which reads the verified document would find
        Assert.Equal( "fake", signed.SelectSingleNode( "//data" )!.InnerText );

        foreach ( var certificate in new[] { b.Certificate, null } )
        {
            var result = Assert.Single( XmlDigSig.Verify( signed, certificate ).Signatures );

            Assert.True( result.IsValid, result.Error );
            Assert.Equal( "<root><data>value</data></root>", result.SignedDocument!.OuterXml );
        }
    }


    /// <summary>
    /// Verifying neither changes the document, nor ties the signed one to it.
    /// </summary>
    [Fact]
    public async Task SignedDocumentIsACopy()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var signed = await SignEnvelopedAsync( b );
        var before = signed.OuterXml;

        var result = Assert.Single( XmlDigSig.Verify( signed, b.Certificate ).Signatures );
        Assert.Equal( before, signed.OuterXml );

        signed.SelectSingleNode( "/root/data" )!.InnerText = "changed";
        Assert.Equal( "value", result.SignedDocument!.SelectSingleNode( "/root/data" )!.InnerText );
    }


    /// <summary />
    [Fact]
    public async Task OnlyValidEnvelopedSignaturesHaveSignedDocument()
    {
        var b = _f.Get( KeyType.EcdsaP256 );

        var tampered = await SignEnvelopedAsync( b );
        tampered.SelectSingleNode( "/root/data" )!.InnerText = "tampered";

        var result = Assert.Single( XmlDigSig.Verify( tampered, b.Certificate ).Signatures );
        Assert.False( result.IsValid );
        Assert.Null( result.SignedDocument );

        // Digest matches, but the signature is someone else's
        var other = Assert.Single( XmlDigSig.Verify( await SignEnvelopedAsync( b ), _f.Get( KeyType.EcdsaP384 ).Certificate ).Signatures );
        Assert.False( other.IsValid );
        Assert.Null( other.SignedDocument );

        var enveloping = Assert.Single( XmlDigSig.VerifyEnveloping( await SignEnvelopingAsync( b, "<order />" ), b.Certificate ).Signatures );
        Assert.True( enveloping.IsValid );
        Assert.Null( enveloping.SignedDocument );
    }


    /// <summary>
    /// Signatures made by .NET itself, whose last transform does not return the
    /// bytes to hash: it is canonicalized implicitly.
    /// </summary>
    [Theory]
    [InlineData( "", false )]
    [InlineData( "", true )]
    [InlineData( "#xpointer(/)", false )]
    public void ImplicitCanonicalizationHasSignedDocument( string uri, bool xpath )
    {
        using var rsa = RSA.Create( 2048 );
        var doc = Load( "<root xmlns:p='urn:p'>\n  <!-- comment --><p:data b='2' a='1'>value</p:data>\n</root>" );

        var signedXml = new SignedXml( doc ) { SigningKey = rsa };
        signedXml.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signedXml.KeyInfo.AddClause( new RSAKeyValue( rsa ) );

        var reference = new Reference( uri );
        reference.AddTransform( new XmlDsigEnvelopedSignatureTransform() );

        var exclude = new XPathExclusion() { XPath = "not( self::text()[ . = 'none' ] )" };

        if ( xpath == true )
            reference.AddTransform( exclude.ToTransform() );

        signedXml.AddReference( reference );
        signedXml.ComputeSignature();
        doc.DocumentElement!.AppendChild( doc.ImportNode( signedXml.GetXml(), true ) );

        var result = Assert.Single( XmlDigSig.Verify( doc, allowedXPaths: [ exclude ] ).Signatures );

        Assert.True( result.IsValid, result.Error );
        Assert.Equal( "value", result.SignedDocument!.DocumentElement!.InnerText.Trim() );
        Assert.Empty( result.SignedDocument.GetElementsByTagName( "Signature", XmlNs.DigSig ) );
    }


    /// <summary>
    /// A signer's XPath can leave something which is not a document: the
    /// signature is still valid, but there is no document to read.
    /// </summary>
    [Fact]
    public async Task SignedContentWhichIsNotADocumentIsNull()
    {
        var b = _f.Get( KeyType.EcdsaP256 );
        var exclude = new XPathExclusion() { XPath = "self::text()" };

        var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( "<root><data>value</data></root>" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
            ReferenceTransforms = [ exclude.ToTransform() ],
        }, cancellationToken: TestContext.Current.CancellationToken );

        var result = Assert.Single( XmlDigSig.Verify( signed, b.Certificate, [ exclude ] ).Signatures );

        Assert.True( result.IsValid, result.Error );
        Assert.Null( result.SignedDocument );
    }


    /// <summary>
    /// Makes a signature malformed, the way untrusted input could be.
    /// </summary>
    private static void Break( XmlDocument signed, string malformation )
    {
        XmlElement Select( string xpath ) => (XmlElement) signed.SelectSingleNode( xpath, Ns )!;
        void Remove( string xpath ) { var e = Select( xpath ); e.ParentNode!.RemoveChild( e ); }

        switch ( malformation )
        {
            case "empty SignedInfo": Select( "//ds:SignedInfo" ).InnerXml = ""; break;
            case "no SignatureValue": Remove( "//ds:SignatureValue" ); break;
            case "SignatureValue not base64": Select( "//ds:SignatureValue" ).InnerText = "@@@"; break;
            case "unknown SignatureMethod": Select( "//ds:SignatureMethod" ).SetAttribute( "Algorithm", "urn:unknown" ); break;
            case "unknown transform": Select( "//ds:Transform" ).SetAttribute( "Algorithm", "urn:unknown" ); break;
            case "DigestValue not base64": Select( "//ds:DigestValue" ).InnerText = "@@@"; break;
            case "no DigestValue": Remove( "//ds:DigestValue" ); break;
            case "certificate not base64": Select( "//ds:X509Certificate" ).InnerText = "@@@"; break;
            case "certificate garbage": Select( "//ds:X509Certificate" ).InnerText = "AAAA"; break;

            case "XPath canonicalization":
                var c14n = Select( "//ds:CanonicalizationMethod" );
                c14n.SetAttribute( "Algorithm", SignedXml.XmlDsigXPathTransformUrl );
                var xpath = signed.CreateElement( "ds", "XPath", XmlNs.DigSig );
                xpath.InnerText = "1";
                c14n.AppendChild( xpath );
                break;

            case "ambiguous reference":
                Select( "//ds:Reference" ).SetAttribute( "URI", "#twice" );
                foreach ( var name in new[] { "a", "b" } )
                {
                    var e = signed.CreateElement( name );
                    e.SetAttribute( "Id", "twice" );
                    signed.DocumentElement!.AppendChild( e );
                }
                break;

            default: throw new ArgumentOutOfRangeException( nameof( malformation ) );
        }
    }


    /// <summary />
    private async Task<XmlDocument> SignEnvelopingAsync( Fixture.Bundle b, string xml )
    {
        return await XmlDigSig.SignAsync( SignatureType.Enveloping, Load( xml ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
        }, cancellationToken: TestContext.Current.CancellationToken );
    }


    /// <summary />
    private async Task<XmlDocument> SignEnvelopedAsync( Fixture.Bundle b, IEnvelopedSignaturePlacement? placement = null, SignatureProfile profile = SignatureProfile.XmlDigSig )
    {
        return await XmlDigSig.SignAsync( SignatureType.Enveloped, Load( "<root><data>value</data></root>" ), _cp, b.KeyReference, HashAlgorithmName.SHA256, new XmlDigSigOptions()
        {
            Profile = profile,
            EnvelopedSignaturePlacement = placement ?? new LastChildPlacement(),
            Certificate = b.Certificate,
            AddKeyInfo = KeyInfoPart.Certificate,
        }, cancellationToken: TestContext.Current.CancellationToken );
    }


    /// <summary />
    private static XmlDocument Load( string xml )
    {
        var doc = new XmlDocument() { PreserveWhitespace = true };
        doc.LoadXml( xml );
        return doc;
    }
}
