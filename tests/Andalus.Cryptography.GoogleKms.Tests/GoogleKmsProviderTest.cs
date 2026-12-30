using Google.Api.Gax.Grpc;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.X509;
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
            } );
        }


        public override Task<CryptoKeyVersion> GetCryptoKeyVersionAsync( GetCryptoKeyVersionRequest request, CallSettings? callSettings = null )
        {
            return Task.FromResult( new CryptoKeyVersion()
            {
                Name = request.Name,
                State = CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled,
                Algorithm = this.Created?.CryptoKey.VersionTemplate.Algorithm ?? this.Algorithm,
            } );
        }


        public override Task<AsymmetricSignResponse> AsymmetricSignAsync( AsymmetricSignRequest request, CallSettings? callSettings = null )
        {
            this.Signed = request;

            return Task.FromResult( new AsymmetricSignResponse()
            {
                Name = request.Name,
                Signature = ByteString.CopyFrom( 1, 2, 3 ),
            } );
        }
    }
}
