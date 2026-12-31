using Amazon;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using System.Security.Cryptography;

namespace Andalus.Cryptography.AwsKms.Tests;

/// <summary>
/// Runs the provider against an in-memory KMS which does real cryptography,
/// including unwrapping imported key material: no AWS account needed.
/// </summary>
public class FakeKmsTest
{
    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaSecp256k1, "SHA256" )]
    [InlineData( KeyType.EcdsaP256, "SHA256" )]
    [InlineData( KeyType.EcdsaP384, "SHA384" )]
    [InlineData( KeyType.EcdsaP521, "SHA512" )]
    [InlineData( KeyType.Rsa2048, "SHA256" )]
    [InlineData( KeyType.Rsa2048, "SHA384" )]
    [InlineData( KeyType.Rsa2048, "SHA512" )]
    [InlineData( KeyType.Rsa3072, "SHA256" )]
    public async Task CreateSignVerify( KeyType keyType, string hash )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "keys",
            KeyType = keyType,
            Tags = { [ "env" ] = "test" },
        }, ct );

        var created = Assert.Single( kms.CreateKeyRequests );
        Assert.Equal( KeyUsageType.SIGN_VERIFY, created.KeyUsage );
        Assert.Equal( "env", Assert.Single( created.Tags ).TagKey );
        Assert.Equal( "alias/keys", Assert.Single( kms.Aliases ).AliasName );

        await AssertSignVerifyAsync( p, key, new HashAlgorithmName( hash ), ct );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.EcdsaSecp256k1 )]
    [InlineData( KeyType.EcdsaP384 )]
    [InlineData( KeyType.Rsa2048 )]
    public async Task ImportWrapsKeyMaterial( KeyType keyType )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        var keyPair = KeyPair.CreateKey( keyType );

        var key = await p.ImportKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "imported",
            KeyType = keyType,
            Tags = { [ "origin" ] = "import" },
        }, keyPair, ct );

        // The fake unwrapped the material with the wrapping algorithm the provider asked for
        var expectedWrap = keyType.Family() == KeyFamily.Rsa
            ? AlgorithmSpec.RSA_AES_KEY_WRAP_SHA_256
            : AlgorithmSpec.RSAES_OAEP_SHA_256;

        Assert.Equal( expectedWrap, Assert.Single( kms.ImportParameterRequests ).WrappingAlgorithm );

        var created = Assert.Single( kms.CreateKeyRequests );
        Assert.Equal( OriginType.EXTERNAL, created.Origin );

        var tag = Assert.Single( created.Tags );
        Assert.Equal( "origin", tag.TagKey );
        Assert.Equal( "import", tag.TagValue );

        Assert.Empty( kms.DeletionRequests );

        // The imported key is the one from the key pair
        var spki = await p.GetPublicKeyAsync( key, ct );
        Assert.Equal( PublicKeyOf( keyPair ), spki );

        await AssertSignVerifyAsync( p, key, keyType.DefaultHashAlgorithm(), ct );
    }


    /// <summary>
    /// When the import fails after the key shell is created, the shell is
    /// scheduled for deletion and the original exception is rethrown.
    /// </summary>
    [Fact]
    public async Task ImportFailureDeletesKeyShell()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        kms.FailAlias = true;

        await Assert.ThrowsAsync<AlreadyExistsException>( () => p.ImportKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "taken",
            KeyType = KeyType.EcdsaP256,
        }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        var deletion = Assert.Single( kms.DeletionRequests );
        Assert.Equal( kms.CreatedKeyIds.Single(), deletion.KeyId );
        Assert.Equal( 7, deletion.PendingWindowInDays );
    }


    /// <summary>
    /// When deleting the shell fails too, the caller gets the reason for the
    /// failed import, not for the failed cleanup.
    /// </summary>
    [Fact]
    public async Task ImportFailureIsKeptWhenCleanupFails()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        kms.FailAlias = true;
        kms.FailDeletion = true;

        await Assert.ThrowsAsync<AlreadyExistsException>( () => p.ImportKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "taken",
            KeyType = KeyType.EcdsaP256,
        }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        Assert.Equal( 1, kms.DeletionCalls );
        Assert.Empty( kms.DeletionRequests );
    }


    /// <summary />
    [Fact]
    public async Task RemoveSchedulesDeletion()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "k", KeyType = KeyType.EcdsaP256 }, ct );
        await p.RemoveKeyPairAsync( key, ct );

        var deletion = Assert.Single( kms.DeletionRequests );
        Assert.Equal( key.KeyId, deletion.KeyId );
        Assert.Equal( 7, deletion.PendingWindowInDays );
    }


    /// <summary />
    [Fact]
    public async Task RemoveKeyPendingDeletionThrows()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        kms.FailDeletion = true;

        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "k", KeyType = KeyType.EcdsaP256 }, ct );

        await Assert.ThrowsAsync<InvalidOperationException>( () => p.RemoveKeyPairAsync( key, ct ) );
    }


    /// <summary />
    [Fact]
    public async Task RemoveUnknownKeyThrows()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();

        var key = new KeyReference() { KeyId = "arn:aws:kms:eu-west-1:111122223333:key/unknown", KeyType = KeyType.EcdsaP256 };

        await Assert.ThrowsAsync<NotFoundException>( () => p.RemoveKeyPairAsync( key, ct ) );

        Assert.Empty( kms.DeletionRequests );
    }


    /// <summary />
    [Fact]
    public async Task CreateRejectsUnsupportedHashBeforeCallingService()
    {
        var (p, kms) = Create();

        await Assert.ThrowsAsync<NotSupportedException>( () => p.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "k",
            KeyType = KeyType.Rsa2048,
            HashAlgorithm = HashAlgorithmName.SHA1,
        }, TestContext.Current.CancellationToken ) );

        Assert.Empty( kms.CreateKeyRequests );
    }


    /// <summary>
    /// Signs through the provider, then checks the signature both through the
    /// provider and locally against the public key.
    /// </summary>
    private static async Task AssertSignVerifyAsync( ICryptoProvider p, KeyReference key, HashAlgorithmName han, CancellationToken ct )
    {
        var hash = HashData( han, [ 1, 2, 3 ] );
        var signature = ( await p.SignHashAsync( key, hash, han, ct ) ).Signature;

        Assert.True( await p.VerifyHashAsync( key, hash, signature, han, ct ) );
        Assert.False( await p.VerifyHashAsync( key, HashData( han, [ 9 ] ), signature, han, ct ) );

        var spki = await p.GetPublicKeyAsync( key, ct );

        if ( key.KeyType.Family() == KeyFamily.Ecdsa )
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo( spki, out _ );
            Assert.True( ecdsa.VerifyHash( hash, signature, DSASignatureFormat.Rfc3279DerSequence ) );
        }
        else
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo( spki, out _ );
            Assert.True( rsa.VerifyHash( hash, signature, han, RSASignaturePadding.Pkcs1 ) );
        }
    }


    /// <summary />
    private static byte[] HashData( HashAlgorithmName han, byte[] data ) => han.Name switch
    {
        "SHA256" => SHA256.HashData( data ),
        "SHA384" => SHA384.HashData( data ),
        _ => SHA512.HashData( data ),
    };


    /// <summary />
    private static byte[] PublicKeyOf( KeyPair keyPair )
    {
        using var key = keyPair.KeyType.Family() == KeyFamily.Ecdsa ? (AsymmetricAlgorithm) ECDsa.Create() : RSA.Create();
        key.ImportFromPem( keyPair.PublicPem );
        return key.ExportSubjectPublicKeyInfo();
    }


    /// <summary />
    private static (ICryptoProvider Provider, FakeKms Kms) Create()
    {
        var kms = new FakeKms();
        var p = new AwsKmsCryptoProvider( new AwsKmsCryptoProviderOptions() { KmsClient = kms } );

        return (p, kms);
    }


    /// <summary>
    /// In-memory KMS: keeps real keys, signs and verifies with them, and
    /// unwraps imported key material the way AWS KMS does.
    /// </summary>
    private sealed class FakeKms : AmazonKeyManagementServiceClient
    {
        private readonly Dictionary<string, AsymmetricAlgorithm?> _keys = new();
        private readonly RSA _wrappingKey = RSA.Create( 4096 );

        public FakeKms()
            : base( new AnonymousAWSCredentials(), RegionEndpoint.EUWest1 )
        {
        }

        public bool FailAlias { get; set; }
        public bool FailDeletion { get; set; }
        public List<CreateKeyRequest> CreateKeyRequests { get; } = new();
        public List<string> CreatedKeyIds { get; } = new();
        public List<CreateAliasRequest> Aliases { get; } = new();
        public List<GetParametersForImportRequest> ImportParameterRequests { get; } = new();
        public List<ScheduleKeyDeletionRequest> DeletionRequests { get; } = new();

        /// <summary>Deletions asked for, failed ones included.</summary>
        public int DeletionCalls { get; private set; }


        public override Task<CreateKeyResponse> CreateKeyAsync( CreateKeyRequest request, CancellationToken cancellationToken = default )
        {
            this.CreateKeyRequests.Add( request );

            var id = Guid.NewGuid().ToString();
            var arn = $"arn:aws:kms:eu-west-1:111122223333:key/{id}";
            var key = request.Origin == OriginType.EXTERNAL ? null : Generate( request.KeySpec );

            _keys[ id ] = key;
            _keys[ arn ] = key;
            this.CreatedKeyIds.Add( id );

            return Task.FromResult( new CreateKeyResponse() { KeyMetadata = new KeyMetadata() { KeyId = id, Arn = arn } } );
        }


        public override Task<CreateAliasResponse> CreateAliasAsync( CreateAliasRequest request, CancellationToken cancellationToken = default )
        {
            if ( this.FailAlias == true )
                throw new AlreadyExistsException( $"Alias {request.AliasName} already exists." );

            this.Aliases.Add( request );
            return Task.FromResult( new CreateAliasResponse() );
        }


        public override Task<GetParametersForImportResponse> GetParametersForImportAsync( GetParametersForImportRequest request, CancellationToken cancellationToken = default )
        {
            this.ImportParameterRequests.Add( request );

            return Task.FromResult( new GetParametersForImportResponse()
            {
                KeyId = request.KeyId,
                ImportToken = new MemoryStream( [ 0x42 ] ),
                PublicKey = new MemoryStream( _wrappingKey.ExportSubjectPublicKeyInfo() ),
            } );
        }


        public override Task<ImportKeyMaterialResponse> ImportKeyMaterialAsync( ImportKeyMaterialRequest request, CancellationToken cancellationToken = default )
        {
            var wrapped = request.EncryptedKeyMaterial.ToArray();
            var algorithm = this.ImportParameterRequests.Last().WrappingAlgorithm;
            byte[] pkcs8;

            if ( algorithm == AlgorithmSpec.RSAES_OAEP_SHA_256 )
            {
                pkcs8 = _wrappingKey.Decrypt( wrapped, RSAEncryptionPadding.OaepSHA256 );
            }
            else
            {
                // [RSA-OAEP(AES key)][AES-KWP(PKCS#8)]
                var size = _wrappingKey.KeySize / 8;
                var aesKey = _wrappingKey.Decrypt( wrapped[ ..size ], RSAEncryptionPadding.OaepSHA256 );

                var engine = new AesWrapPadEngine();
                engine.Init( false, new KeyParameter( aesKey ) );
                pkcs8 = engine.Unwrap( wrapped, size, wrapped.Length - size );
            }

            AsymmetricAlgorithm key;

            try
            {
                var ecdsa = ECDsa.Create();
                ecdsa.ImportPkcs8PrivateKey( pkcs8, out _ );
                key = ecdsa;
            }
            catch ( CryptographicException )
            {
                var rsa = RSA.Create();
                rsa.ImportPkcs8PrivateKey( pkcs8, out _ );
                key = rsa;
            }

            foreach ( var k in _keys.Keys.Where( k => k.EndsWith( request.KeyId ) ).ToList() )
                _keys[ k ] = key;

            return Task.FromResult( new ImportKeyMaterialResponse() );
        }


        public override Task<GetPublicKeyResponse> GetPublicKeyAsync( GetPublicKeyRequest request, CancellationToken cancellationToken = default )
        {
            return Task.FromResult( new GetPublicKeyResponse()
            {
                KeyId = request.KeyId,
                PublicKey = new MemoryStream( _keys[ request.KeyId ]!.ExportSubjectPublicKeyInfo() ),
            } );
        }


        public override Task<SignResponse> SignAsync( SignRequest request, CancellationToken cancellationToken = default )
        {
            Assert.Equal( MessageType.DIGEST, request.MessageType );

            var hash = request.Message.ToArray();
            var signature = _keys[ request.KeyId ] switch
            {
                ECDsa ecdsa => ecdsa.SignHash( hash, DSASignatureFormat.Rfc3279DerSequence ),
                RSA rsa => rsa.SignHash( hash, HashOf( request.SigningAlgorithm ), RSASignaturePadding.Pkcs1 ),
                _ => throw new InvalidOperationException(),
            };

            return Task.FromResult( new SignResponse()
            {
                KeyId = request.KeyId,
                Signature = new MemoryStream( signature ),
                SigningAlgorithm = request.SigningAlgorithm,
            } );
        }


        public override Task<VerifyResponse> VerifyAsync( VerifyRequest request, CancellationToken cancellationToken = default )
        {
            var hash = request.Message.ToArray();
            var signature = request.Signature.ToArray();

            var valid = _keys[ request.KeyId ] switch
            {
                ECDsa ecdsa => ecdsa.VerifyHash( hash, signature, DSASignatureFormat.Rfc3279DerSequence ),
                RSA rsa => rsa.VerifyHash( hash, signature, HashOf( request.SigningAlgorithm ), RSASignaturePadding.Pkcs1 ),
                _ => throw new InvalidOperationException(),
            };

            return Task.FromResult( new VerifyResponse() { KeyId = request.KeyId, SignatureValid = valid } );
        }


        public override Task<ScheduleKeyDeletionResponse> ScheduleKeyDeletionAsync( ScheduleKeyDeletionRequest request, CancellationToken cancellationToken = default )
        {
            this.DeletionCalls++;

            if ( _keys.ContainsKey( request.KeyId ) == false )
                throw new NotFoundException( $"Key '{request.KeyId}' does not exist." );

            if ( this.FailDeletion == true )
                throw new KMSInvalidStateException( "Key is pending deletion." );

            this.DeletionRequests.Add( request );
            return Task.FromResult( new ScheduleKeyDeletionResponse() { KeyId = request.KeyId } );
        }


        private static AsymmetricAlgorithm Generate( KeySpec spec ) => spec.Value switch
        {
            "ECC_NIST_P256" => ECDsa.Create( ECCurve.NamedCurves.nistP256 ),
            "ECC_NIST_P384" => ECDsa.Create( ECCurve.NamedCurves.nistP384 ),
            "ECC_NIST_P521" => ECDsa.Create( ECCurve.NamedCurves.nistP521 ),
            "ECC_SECG_P256K1" => ECDsa.Create( ECCurve.CreateFromValue( "1.3.132.0.10" ) ),
            "RSA_2048" => RSA.Create( 2048 ),
            "RSA_3072" => RSA.Create( 3072 ),
            "RSA_4096" => RSA.Create( 4096 ),
            _ => throw new NotSupportedException( spec.Value ),
        };


        private static HashAlgorithmName HashOf( SigningAlgorithmSpec spec ) => spec.Value switch
        {
            "RSASSA_PKCS1_V1_5_SHA_256" => HashAlgorithmName.SHA256,
            "RSASSA_PKCS1_V1_5_SHA_384" => HashAlgorithmName.SHA384,
            "RSASSA_PKCS1_V1_5_SHA_512" => HashAlgorithmName.SHA512,
            _ => throw new NotSupportedException( spec.Value ),
        };
    }
}
