using Andalus.Cryptography.Xml;
using Net.Pkcs11Interop.Common;
using System.Security.Cryptography;
using System.Xml;

namespace Andalus.Cryptography.BouncyHsm.Tests;

/// <summary>
/// Runs the PKCS#11 provider against a real (simulated) token.
/// </summary>
public class BouncyHsmProviderTest
{
    private readonly BouncyHsmFixture _f;


    /// <summary />
    public BouncyHsmProviderTest( BouncyHsmFixture fixture )
    {
        _f = fixture;
    }


    /// <summary>
    /// Signatures must verify both through the token and locally against the
    /// public key: the local check proves RSA signatures are standard
    /// PKCS#1 v1.5 (DigestInfo included), for any hash.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP256, "SHA256" )]
    [InlineData( KeyType.EcdsaP384, "SHA384" )]
    [InlineData( KeyType.EcdsaP521, "SHA512" )]
    [InlineData( KeyType.EcdsaSecp256k1, "SHA256" )]
    [InlineData( KeyType.Rsa2048, "SHA256" )]
    [InlineData( KeyType.Rsa2048, "SHA384" )]
    [InlineData( KeyType.Rsa2048, "SHA512" )]
    [InlineData( KeyType.Rsa3072, "SHA256" )]
    public async Task CreateSignVerify( KeyType keyType, string hash )
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var p = _f.Provider;
        var han = new HashAlgorithmName( hash );

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = $"{keyType}-{hash}", KeyType = keyType }, ct );

        try
        {
            var digest = HashData( han, [ 1, 2, 3 ] );
            var signature = ( await p.SignHashAsync( key, digest, han, ct ) ).Signature;

            Assert.True( await p.VerifyHashAsync( key, digest, signature, han, ct ) );
            Assert.False( await p.VerifyHashAsync( key, HashData( han, [ 9 ] ), signature, han, ct ) );

            var spki = await p.GetPublicKeyAsync( key, ct );

            if ( keyType.Family() == KeyFamily.Ecdsa )
            {
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo( spki, out _ );
                Assert.True( ecdsa.VerifyHash( digest, signature, DSASignatureFormat.Rfc3279DerSequence ) );
            }
            else
            {
                using var rsa = RSA.Create();
                rsa.ImportSubjectPublicKeyInfo( spki, out _ );
                Assert.Equal( (int) KeySize( keyType ), rsa.KeySize );
                Assert.True( rsa.VerifyHash( digest, signature, han, RSASignaturePadding.Pkcs1 ) );
            }
        }
        finally
        {
            await p.RemoveKeyPairAsync( key, ct );
        }
    }


    /// <summary>
    /// CSR and self-signed certificate, signed by the token's key.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.Rsa2048 )]
    public async Task CsrAndCertificate( KeyType keyType )
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var p = _f.Provider;

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = $"cert-{keyType}", KeyType = keyType }, ct );

        try
        {
            var csr = await CsrSigner.CreateAsync( p, key, new CsrData() { CommonName = "BouncyHsm", Country = "PT" }, cancellationToken: ct );
            Assert.True( csr.Verify() );

            var cert = await X509.SelfSignAsync( p, key, csr, cancellationToken: ct );
            cert.Verify( cert.GetPublicKey() );
            Assert.Contains( "CN=BouncyHsm", cert.SubjectDN.ToString() );
        }
        finally
        {
            await p.RemoveKeyPairAsync( key, ct );
        }
    }


    /// <summary>
    /// XML signature made with the token's key, verified against its certificate.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP256, "SHA256" )]
    [InlineData( KeyType.Rsa2048, "SHA384" )]
    public async Task XmlSignature( KeyType keyType, string hash )
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var p = _f.Provider;

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = $"xml-{keyType}", KeyType = keyType }, ct );

        try
        {
            var csr = await CsrSigner.CreateAsync( p, key, new CsrData() { CommonName = "XML" }, cancellationToken: ct );
            var cert = ( await X509.SelfSignAsync( p, key, csr, cancellationToken: ct ) ).ToX509Certificate2();

            var doc = new XmlDocument() { PreserveWhitespace = true };
            doc.LoadXml( "<invoice><total>10.00</total></invoice>" );

            var signed = await XmlDigSig.SignAsync( SignatureType.Enveloped, doc, p, key, new HashAlgorithmName( hash ), new XmlDigSigOptions()
            {
                Certificate = cert,
                AddKeyInfo = KeyInfoPart.Certificate,
            }, cancellationToken: TestContext.Current.CancellationToken );

            Assert.True( XmlDigSig.Verify( signed, cert ).IsValid );

            signed.SelectSingleNode( "/invoice/total" )!.InnerText = "0.01";
            Assert.False( XmlDigSig.Verify( signed, cert ).IsValid );
        }
        finally
        {
            await p.RemoveKeyPairAsync( key, ct );
        }
    }


    /// <summary>
    /// Key ids are the hex CKA_ID (a random 16-byte value), distinct per key.
    /// </summary>
    [Fact]
    public async Task KeyIdsAreDistinct()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var p = _f.Provider;

        var a = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "same-name", KeyType = KeyType.EcdsaP256 }, ct );
        var b = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "same-name", KeyType = KeyType.EcdsaP256 }, ct );

        try
        {
            Assert.NotEqual( a.KeyId, b.KeyId );
            Assert.Equal( 16, Convert.FromHexString( a.KeyId ).Length );
        }
        finally
        {
            await p.RemoveKeyPairAsync( a, ct );
            await p.RemoveKeyPairAsync( b, ct );
        }
    }


    /// <summary />
    [Fact]
    public async Task RemovedKeyCannotSign()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;
        var p = _f.Provider;

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "removed", KeyType = KeyType.EcdsaP256 }, ct );
        await p.RemoveKeyPairAsync( key, ct );

        await Assert.ThrowsAsync<CryptographicException>( () => p.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct ) );
        await Assert.ThrowsAsync<CryptographicException>( () => p.GetPublicKeyAsync( key, ct ) );
    }


    /// <summary />
    [Fact]
    public async Task UnsupportedHashIsRejectedBeforeCreatingKey()
    {
        Skip();

        await Assert.ThrowsAsync<NotSupportedException>( () => _f.Provider.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "md5",
            KeyType = KeyType.Rsa2048,
            HashAlgorithm = HashAlgorithmName.MD5,
        }, TestContext.Current.CancellationToken ) );
    }


    /// <summary>
    /// A failed login must not leave its session open: that would keep the
    /// token's login state alive and break every later login on the slot.
    /// </summary>
    [Fact]
    public async Task WrongPinIsRejectedAndLeavesSlotUsable()
    {
        Skip();
        var ct = TestContext.Current.CancellationToken;

        using ( var p = new BouncyHsmCryptoProvider( new BouncyHsmCryptoProviderOptions()
        {
            SlotId = _f.SlotId,
            UserPin = "000000",
        } ) )
        {
            var ex = await Assert.ThrowsAnyAsync<Pkcs11Exception>( () => p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "pin", KeyType = KeyType.EcdsaP256 }, ct ) );
            Assert.Equal( CKR.CKR_PIN_INCORRECT, ex.RV );
        }

        var key = await _f.Provider.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "after-pin", KeyType = KeyType.EcdsaP256 }, ct );
        await _f.Provider.SignHashAsync( key, new byte[ 32 ], HashAlgorithmName.SHA256, ct );
        await _f.Provider.RemoveKeyPairAsync( key, ct );
    }


    /// <summary />
    [Fact]
    public void UnknownSlotIsRejected()
    {
        Skip();

        Assert.Throws<CryptographicException>( () => new BouncyHsmCryptoProvider( new BouncyHsmCryptoProviderOptions()
        {
            SlotId = 987654,
            UserPin = BouncyHsmFixture.UserPin,
        } ) );
    }


    /// <summary />
    private void Skip()
    {
        Assert.SkipUnless( _f.Enabled, $"BouncyHsm is not running at {_f.Url}." );
    }


    /// <summary />
    private static ulong KeySize( KeyType keyType ) => keyType switch
    {
        KeyType.Rsa2048 => 2048,
        KeyType.Rsa3072 => 3072,
        _ => 4096,
    };


    /// <summary />
    private static byte[] HashData( HashAlgorithmName han, byte[] data ) => han.Name switch
    {
        "SHA256" => SHA256.HashData( data ),
        "SHA384" => SHA384.HashData( data ),
        _ => SHA512.HashData( data ),
    };
}
