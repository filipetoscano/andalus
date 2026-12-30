using Google.Api.Gax.Grpc;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Security;
using System.Security.Cryptography;
using Algorithm = Google.Cloud.Kms.V1.CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm;

namespace Andalus.Cryptography.GoogleKms.Tests;

/// <summary>
/// Runs the provider against an in-memory KMS client: no Google credentials needed.
/// </summary>
public class GoogleKmsProviderTest
{
    private const string VersionName = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";


    /// <summary />
    [Theory]
    [InlineData( KeyType.Rsa2048, null, Algorithm.RsaSignPkcs12048Sha256, "SHA256" )]
    [InlineData( KeyType.Rsa3072, null, Algorithm.RsaSignPkcs13072Sha256, "SHA256" )]
    [InlineData( KeyType.Rsa4096, null, Algorithm.RsaSignPkcs14096Sha256, "SHA256" )]
    [InlineData( KeyType.Rsa4096, "SHA512", Algorithm.RsaSignPkcs14096Sha512, "SHA512" )]
    [InlineData( KeyType.EcdsaP256, null, Algorithm.EcSignP256Sha256, "SHA256" )]
    [InlineData( KeyType.EcdsaP384, null, Algorithm.EcSignP384Sha384, "SHA384" )]
    [InlineData( KeyType.EcdsaSecp256k1, "SHA256", Algorithm.EcSignSecp256K1Sha256, "SHA256" )]
    public async Task CreateUsesAlgorithmForHash( KeyType keyType, string? hash, Algorithm expected, string requiredHash )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "k",
            KeyType = keyType,
            HashAlgorithm = hash is null ? null : new HashAlgorithmName( hash ),
        }, ct );

        Assert.Equal( expected, kms.Created!.CryptoKey.VersionTemplate.Algorithm );

        Assert.Equal( requiredHash, ( await p.GetRequiredHashAlgorithmAsync( key, ct ) )!.Value.Name );
        Assert.Equal( 0, kms.GetPublicKeyCalls );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.Rsa2048, "SHA384" )]
    [InlineData( KeyType.Rsa3072, "SHA512" )]
    [InlineData( KeyType.EcdsaP256, "SHA384" )]
    [InlineData( KeyType.EcdsaP384, "SHA256" )]
    [InlineData( KeyType.EcdsaP521, null )]
    [InlineData( KeyType.Rsa2048, "SHA1" )]
    public async Task CreateRejectsUnsupportedPair( KeyType keyType, string? hash )
    {
        var (p, kms) = Create();

        await Assert.ThrowsAsync<NotSupportedException>( () => p.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "k",
            KeyType = keyType,
            HashAlgorithm = hash is null ? null : new HashAlgorithmName( hash ),
        }, TestContext.Current.CancellationToken ) );

        Assert.Null( kms.Created );
    }


    /// <summary>
    /// A key created outside the library, such as RSA-4096 with SHA-256, must
    /// be reported from its real algorithm, which is fetched once.
    /// </summary>
    [Fact]
    public async Task RequiredHashComesFromService()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create( Algorithm.RsaSignPkcs14096Sha256 );
        var key = Ref( KeyType.Rsa4096 );

        Assert.Equal( HashAlgorithmName.SHA256, await p.GetRequiredHashAlgorithmAsync( key, ct ) );
        Assert.Equal( HashAlgorithmName.SHA256, await p.ResolveHashAlgorithmAsync( key, cancellationToken: ct ) );
        Assert.Equal( 1, kms.GetPublicKeyCalls );
    }


    /// <summary />
    [Fact]
    public async Task SignRejectsMismatchedHashBeforeCallingService()
    {
        var (p, kms) = Create( Algorithm.RsaSignPkcs14096Sha512 );

        await Assert.ThrowsAsync<ArgumentException>( () => p.SignHashAsync( Ref( KeyType.Rsa4096 ), new byte[ 32 ], HashAlgorithmName.SHA256, TestContext.Current.CancellationToken ) );

        Assert.Null( kms.Signed );
    }


    /// <summary />
    [Fact]
    public async Task SignBoundKeySendsDigest()
    {
        var (p, kms) = Create( Algorithm.RsaSignPkcs12048Sha256 );
        var hash = SHA256.HashData( [ 1, 2, 3 ] );

        await p.SignHashAsync( Ref( KeyType.Rsa2048 ), hash, HashAlgorithmName.SHA256, TestContext.Current.CancellationToken );

        Assert.Equal( hash, kms.Signed!.Digest.Sha256.ToByteArray() );
        Assert.True( kms.Signed.Data.IsEmpty );
    }


    /// <summary>
    /// Raw PKCS#1 keys have no required hash: the DigestInfo goes in the data.
    /// </summary>
    [Fact]
    public async Task SignRawKeySendsDigestInfo()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create( Algorithm.RsaSignRawPkcs12048 );
        var key = Ref( KeyType.Rsa2048 );
        var hash = SHA384.HashData( [ 1, 2, 3 ] );

        Assert.Null( await p.GetRequiredHashAlgorithmAsync( key, ct ) );

        await p.SignHashAsync( key, hash, HashAlgorithmName.SHA384, ct );

        var expected = new DigestInfo( new AlgorithmIdentifier( NistObjectIdentifiers.IdSha384, DerNull.Instance ), hash ).GetDerEncoded();

        Assert.Equal( expected, kms.Signed!.Data.ToByteArray() );
        Assert.Null( kms.Signed.Digest );
    }


    /// <summary />
    [Fact]
    public async Task KeyTypeMismatchIsRejected()
    {
        var (p, kms) = Create( Algorithm.EcSignP256Sha256 );

        await Assert.ThrowsAsync<ArgumentException>( async () => await p.GetRequiredHashAlgorithmAsync( Ref( KeyType.Rsa2048 ), TestContext.Current.CancellationToken ) );
        await Assert.ThrowsAsync<ArgumentException>( () => p.SignHashAsync( Ref( KeyType.Rsa2048 ), new byte[ 32 ], HashAlgorithmName.SHA256, TestContext.Current.CancellationToken ) );

        Assert.Null( kms.Signed );
    }


    /// <summary />
    [Theory]
    [InlineData( Algorithm.RsaSignPss2048Sha256 )]
    [InlineData( Algorithm.RsaSignPss4096Sha512 )]
    public async Task PssKeysAreRejected( Algorithm algorithm )
    {
        var (p, _) = Create( algorithm );

        await Assert.ThrowsAsync<NotSupportedException>( async () => await p.GetRequiredHashAlgorithmAsync( Ref( KeyType.Rsa2048 ), TestContext.Current.CancellationToken ) );
    }


    /// <summary>
    /// Every algorithm the SDK knows is either supported (and maps back to
    /// itself when created) or rejected: a new algorithm cannot slip through.
    /// </summary>
    [Fact]
    public void EveryAlgorithmIsMappedOrRejected()
    {
        var supported = 0;

        foreach ( var algorithm in Enum.GetValues<Algorithm>() )
        {
            (KeyType KeyType, HashAlgorithmName? HashAlgorithm) d;

            try
            {
                d = GoogleKmsCryptoProvider.DescribeAlgorithm( algorithm );
            }
            catch ( NotSupportedException )
            {
                continue;
            }

            supported++;

            if ( d.HashAlgorithm is { } han )
            {
                Assert.EndsWith( han.Name!.Replace( "SHA", "Sha" ), algorithm.ToString() );
                Assert.Equal( algorithm, GoogleKmsCryptoProvider.MapKeyAlgorithm( d.KeyType, han ) );
            }
            else
            {
                Assert.StartsWith( "RsaSignRawPkcs1", algorithm.ToString() );
            }
        }

        Assert.Equal( 10, supported );
    }


    /// <summary>
    /// Sign through the provider with a real key held by the fake, then verify
    /// through the provider (which verifies locally from the public key).
    /// </summary>
    [Theory]
    [InlineData( Algorithm.EcSignP256Sha256, KeyType.EcdsaP256, "SHA256" )]
    [InlineData( Algorithm.EcSignP384Sha384, KeyType.EcdsaP384, "SHA384" )]
    [InlineData( Algorithm.EcSignSecp256K1Sha256, KeyType.EcdsaSecp256k1, "SHA256" )]
    [InlineData( Algorithm.RsaSignPkcs12048Sha256, KeyType.Rsa2048, "SHA256" )]
    [InlineData( Algorithm.RsaSignPkcs14096Sha512, KeyType.Rsa4096, "SHA512" )]
    [InlineData( Algorithm.RsaSignRawPkcs12048, KeyType.Rsa2048, "SHA384" )]
    [InlineData( Algorithm.RsaSignRawPkcs12048, KeyType.Rsa2048, "SHA512" )]
    public async Task SignVerifyRoundtrip( Algorithm algorithm, KeyType keyType, string hash )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create( algorithm );
        kms.Key = NewKey( keyType );

        var key = Ref( keyType );
        var han = new HashAlgorithmName( hash );
        var digest = HashData( han, [ 1, 2, 3 ] );

        var result = await p.SignHashAsync( key, digest, han, ct );

        Assert.Equal( VersionName, result.KeyVersion );
        Assert.True( await p.VerifyHashAsync( key, digest, result.Signature, han, ct ) );
        Assert.False( await p.VerifyHashAsync( key, HashData( han, [ 9 ] ), result.Signature, han, ct ) );
    }


    /// <summary />
    [Theory]
    [InlineData( Algorithm.EcSignP256Sha256, KeyType.EcdsaP256 )]
    [InlineData( Algorithm.RsaSignPkcs12048Sha256, KeyType.Rsa2048 )]
    public async Task GetPublicKeyReturnsSubjectPublicKeyInfo( Algorithm algorithm, KeyType keyType )
    {
        var (p, kms) = Create( algorithm );
        kms.Key = NewKey( keyType );

        var spki = await p.GetPublicKeyAsync( Ref( keyType ), TestContext.Current.CancellationToken );

        Assert.Equal( kms.Key.ExportSubjectPublicKeyInfo(), spki );
    }


    /// <summary />
    [Fact]
    public async Task VerifyRejectsPssKey()
    {
        var (p, kms) = Create( Algorithm.RsaSignPss2048Sha256 );
        kms.Key = NewKey( KeyType.Rsa2048 );

        await Assert.ThrowsAsync<NotSupportedException>( () => p.VerifyHashAsync( Ref( KeyType.Rsa2048 ), new byte[ 32 ], new byte[ 256 ], HashAlgorithmName.SHA256, TestContext.Current.CancellationToken ) );
    }


    /// <summary />
    [Fact]
    public async Task CreateWaitsForPendingGeneration()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        kms.PendingPolls = 1;

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "k", KeyType = KeyType.EcdsaP256 }, ct );

        Assert.Equal( 2, kms.GetVersionCalls );
        Assert.Equal( KeyType.EcdsaP256, key.KeyType );
        Assert.EndsWith( "/cryptoKeys/k/cryptoKeyVersions/1", key.KeyId );
    }


    /// <summary />
    private static AsymmetricAlgorithm NewKey( KeyType keyType ) => keyType switch
    {
        KeyType.EcdsaP256 => ECDsa.Create( ECCurve.NamedCurves.nistP256 ),
        KeyType.EcdsaP384 => ECDsa.Create( ECCurve.NamedCurves.nistP384 ),
        KeyType.EcdsaSecp256k1 => ECDsa.Create( ECCurve.CreateFromValue( "1.3.132.0.10" ) ),

        // Key size does not matter to the fake: keep the tests fast
        _ => RSA.Create( 2048 ),
    };


    /// <summary />
    private static byte[] HashData( HashAlgorithmName han, byte[] data ) => han.Name switch
    {
        "SHA256" => SHA256.HashData( data ),
        "SHA384" => SHA384.HashData( data ),
        _ => SHA512.HashData( data ),
    };


    /// <summary />
    private static KeyReference Ref( KeyType keyType ) => new() { KeyId = VersionName, KeyType = keyType };


    /// <summary />
    private static (ICryptoProvider Provider, FakeKms Kms) Create( Algorithm algorithm = Algorithm.Unspecified )
    {
        var kms = new FakeKms() { Algorithm = algorithm };

        var p = new GoogleKmsCryptoProvider( new GoogleKmsCryptoProviderOptions()
        {
            ProjectId = "p",
            LocationId = "l",
            KeyRingId = "r",
            KmsClient = kms,
        } );

        return (p, kms);
    }


    /// <summary>
    /// In-memory KMS client: the generated convenience overloads all call these.
    /// </summary>
    private sealed class FakeKms : KeyManagementServiceClient
    {
        public Algorithm Algorithm { get; set; }

        /// <summary>Real key to sign with and serve the public key of, when set.</summary>
        public AsymmetricAlgorithm? Key { get; set; }

        /// <summary>Number of polls which report the version as still generating.</summary>
        public int PendingPolls { get; set; }

        public int GetVersionCalls { get; private set; }

        public int GetPublicKeyCalls { get; private set; }

        public CreateCryptoKeyRequest? Created { get; private set; }

        public AsymmetricSignRequest? Signed { get; private set; }


        public override Task<CryptoKey> CreateCryptoKeyAsync( CreateCryptoKeyRequest request, CallSettings? callSettings = null )
        {
            this.Created = request;
            return Task.FromResult( request.CryptoKey );
        }


        public override Task<PublicKey> GetPublicKeyAsync( GetPublicKeyRequest request, CallSettings? callSettings = null )
        {
            this.GetPublicKeyCalls++;

            return Task.FromResult( new PublicKey()
            {
                Name = request.Name,
                Algorithm = this.Created?.CryptoKey.VersionTemplate.Algorithm ?? this.Algorithm,
                Pem = this.Key?.ExportSubjectPublicKeyInfoPem() ?? "",
            } );
        }


        public override Task<CryptoKeyVersion> GetCryptoKeyVersionAsync( GetCryptoKeyVersionRequest request, CallSettings? callSettings = null )
        {
            this.GetVersionCalls++;

            var state = this.GetVersionCalls <= this.PendingPolls
                ? CryptoKeyVersion.Types.CryptoKeyVersionState.PendingGeneration
                : CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled;

            return Task.FromResult( new CryptoKeyVersion()
            {
                Name = request.Name,
                State = state,
                Algorithm = this.Created?.CryptoKey.VersionTemplate.Algorithm ?? this.Algorithm,
            } );
        }


        public override Task<AsymmetricSignResponse> AsymmetricSignAsync( AsymmetricSignRequest request, CallSettings? callSettings = null )
        {
            this.Signed = request;

            var signature = this.Key switch
            {
                null => [ 1, 2, 3 ],
                ECDsa ecdsa => ecdsa.SignHash( DigestBytes( request.Digest ), DSASignatureFormat.Rfc3279DerSequence ),
                RSA rsa when request.Digest is null => SignRaw( rsa, request.Data.ToByteArray() ),
                RSA rsa => rsa.SignHash( DigestBytes( request.Digest ), DigestAlgorithm( request.Digest ), RSASignaturePadding.Pkcs1 ),
                _ => throw new InvalidOperationException(),
            };

            return Task.FromResult( new AsymmetricSignResponse()
            {
                Name = request.Name,
                Signature = ByteString.CopyFrom( signature ),
            } );
        }


        private static byte[] DigestBytes( Digest digest ) => digest.DigestCase switch
        {
            Digest.DigestOneofCase.Sha256 => digest.Sha256.ToByteArray(),
            Digest.DigestOneofCase.Sha384 => digest.Sha384.ToByteArray(),
            _ => digest.Sha512.ToByteArray(),
        };


        private static HashAlgorithmName DigestAlgorithm( Digest digest ) => digest.DigestCase switch
        {
            Digest.DigestOneofCase.Sha256 => HashAlgorithmName.SHA256,
            Digest.DigestOneofCase.Sha384 => HashAlgorithmName.SHA384,
            _ => HashAlgorithmName.SHA512,
        };


        /// <summary>
        /// Raw PKCS#1: pad and sign the given DigestInfo, as RSA_SIGN_RAW_PKCS1_* does.
        /// </summary>
        private static byte[] SignRaw( RSA rsa, byte[] digestInfo )
        {
            var engine = new Pkcs1Encoding( new RsaBlindedEngine() );
            engine.Init( true, DotNetUtilities.GetRsaKeyPair( rsa.ExportParameters( true ) ).Private );

            return engine.ProcessBlock( digestInfo, 0, digestInfo.Length );
        }
    }
}
