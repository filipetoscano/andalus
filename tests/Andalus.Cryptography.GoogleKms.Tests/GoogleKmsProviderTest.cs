using Google.Api.Gax.Grpc;
using Google.Cloud.Kms.V1;
using Google.LongRunning;
using Google.Protobuf;
using Grpc.Core;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using System.Security.Cryptography;
using Algorithm = Google.Cloud.Kms.V1.CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm;
using Empty = Google.Protobuf.WellKnownTypes.Empty;
using ImportJobState = Google.Cloud.Kms.V1.ImportJob.Types.ImportJobState;
using ImportMethod = Google.Cloud.Kms.V1.ImportJob.Types.ImportMethod;
using Timestamp = Google.Protobuf.WellKnownTypes.Timestamp;
using VersionState = Google.Cloud.Kms.V1.CryptoKeyVersion.Types.CryptoKeyVersionState;

namespace Andalus.Cryptography.GoogleKms.Tests;

/// <summary>
/// Runs the provider against an in-memory KMS client: no Google credentials needed.
/// </summary>
public class GoogleKmsProviderTest
{
    private const string VersionName = "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";

    /// <summary>Import job which <see cref="Create" /> adds and configures.</summary>
    private const string JobId = "andalus-job";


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


    /// <summary>
    /// The fake unwraps the material the way Google does, then signs with it:
    /// a wrong wrap or PKCS#8 encoding fails here.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP256, Algorithm.EcSignP256Sha256 )]
    [InlineData( KeyType.EcdsaP384, Algorithm.EcSignP384Sha384 )]
    [InlineData( KeyType.EcdsaSecp256k1, Algorithm.EcSignSecp256K1Sha256 )]
    [InlineData( KeyType.Rsa2048, Algorithm.RsaSignPkcs12048Sha256 )]
    public async Task ImportRoundtrip( KeyType keyType, Algorithm expected )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        var keyPair = KeyPair.CreateKey( keyType );

        var key = await p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = keyType }, keyPair, ct );

        Assert.Equal( "projects/p/locations/l/keyRings/r/cryptoKeys/imp/cryptoKeyVersions/1", key.KeyId );
        Assert.Equal( keyType, key.KeyType );
        Assert.Equal( expected, Assert.Single( kms.Imports ).Algorithm );
        Assert.Equal( keyPair.GetPublicKeyBytes(), await p.GetPublicKeyAsync( key, ct ) );

        var han = keyType.DefaultHashAlgorithm();
        var digest = HashData( han, [ 1, 2, 3 ] );
        var result = await p.SignHashAsync( key, digest, han, ct );

        Assert.True( await p.VerifyHashAsync( key, digest, result.Signature, han, ct ) );
        Assert.Empty( kms.Destroyed );
        Assert.Empty( kms.DeletedKeys );
    }


    /// <summary />
    [Fact]
    public async Task CreateSetsLabels()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();

        await p.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "k",
            KeyType = KeyType.EcdsaP256,
            Tags = { [ "env" ] = "test" },
        }, ct );

        var label = Assert.Single( kms.Created!.CryptoKey.Labels );
        Assert.Equal( "env", label.Key );
        Assert.Equal( "test", label.Value );
    }


    /// <summary />
    [Fact]
    public async Task ImportCreatesImportOnlyKey()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();

        await p.ImportKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "imp",
            KeyType = KeyType.EcdsaP256,
            Tags = { [ "env" ] = "test" },
        }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct );

        var created = kms.Created!;
        Assert.Equal( "imp", created.CryptoKeyId );
        Assert.True( created.SkipInitialVersionCreation );
        Assert.True( created.CryptoKey.ImportOnly );
        Assert.Equal( Algorithm.EcSignP256Sha256, created.CryptoKey.VersionTemplate.Algorithm );
        Assert.Equal( ProtectionLevel.Hsm, created.CryptoKey.VersionTemplate.ProtectionLevel );
        Assert.Equal( "test", created.CryptoKey.Labels[ "env" ] );

        var import = Assert.Single( kms.Imports );
        Assert.Equal( "projects/p/locations/l/keyRings/r/cryptoKeys/imp", import.Parent );
        Assert.Equal( $"projects/p/locations/l/keyRings/r/importJobs/{JobId}", import.ImportJob );
    }


    /// <summary />
    [Fact]
    public async Task ImportWaitsForJobAndVersion()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        kms.JobPendingPolls = 1;
        kms.VersionStates.Enqueue( VersionState.PendingImport );
        kms.VersionStates.Enqueue( VersionState.PendingImport );

        var key = await p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct );

        Assert.Equal( 2, kms.GetImportJobCalls );
        Assert.Equal( 2, kms.GetVersionCalls );
        Assert.EndsWith( "/cryptoKeyVersions/1", key.KeyId );
    }


    /// <summary>
    /// Every supported import method: the fake unwraps as that method says.
    /// </summary>
    [Theory]
    [InlineData( ImportMethod.RsaOaep3072Sha1Aes256, KeyType.EcdsaP256 )]
    [InlineData( ImportMethod.RsaOaep3072Sha1Aes256, KeyType.Rsa2048 )]
    [InlineData( ImportMethod.RsaOaep4096Sha1Aes256, KeyType.EcdsaP256 )]
    [InlineData( ImportMethod.RsaOaep4096Sha1Aes256, KeyType.Rsa2048 )]
    [InlineData( ImportMethod.RsaOaep3072Sha256Aes256, KeyType.EcdsaP256 )]
    [InlineData( ImportMethod.RsaOaep3072Sha256Aes256, KeyType.Rsa2048 )]
    [InlineData( ImportMethod.RsaOaep4096Sha256Aes256, KeyType.EcdsaP256 )]
    [InlineData( ImportMethod.RsaOaep4096Sha256Aes256, KeyType.Rsa2048 )]
    [InlineData( ImportMethod.RsaOaep3072Sha256, KeyType.EcdsaP256 )]
    [InlineData( ImportMethod.RsaOaep3072Sha256, KeyType.EcdsaP384 )]
    [InlineData( ImportMethod.RsaOaep4096Sha256, KeyType.EcdsaP384 )]
    public async Task ImportWithEachMethod( ImportMethod method, KeyType keyType )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create( importJobId: "job" );
        kms.AddImportJob( "job", method );
        var keyPair = KeyPair.CreateKey( keyType );

        var key = await p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = keyType }, keyPair, ct );

        Assert.Equal( keyPair.GetPublicKeyBytes(), await p.GetPublicKeyAsync( key, ct ) );
    }


    /// <summary>
    /// RSA-OAEP alone cannot hold an RSA private key: rejected before the key
    /// is created.
    /// </summary>
    [Fact]
    public async Task DirectMethodRejectsRsaKey()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create( importJobId: "job" );
        kms.AddImportJob( "job", ImportMethod.RsaOaep3072Sha256 );

        await Assert.ThrowsAsync<ArgumentException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = KeyType.Rsa2048 }, KeyPair.CreateKey( KeyType.Rsa2048 ), ct ) );

        Assert.Null( kms.Created );
    }


    /// <summary />
    [Fact]
    public async Task ImportNeedsImportJobId()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create( importJobId: null );

        var ex = await Assert.ThrowsAsync<InvalidOperationException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        Assert.Contains( nameof( GoogleKmsCryptoProviderOptions.ImportJobId ), ex.Message );
        Assert.Equal( 0, kms.GetImportJobCalls );
        Assert.Null( kms.Created );
    }


    /// <summary>
    /// A job which is missing, expired, not active, not HSM, or uses an unknown method is
    /// rejected before the key is created: a failed import uses up the name.
    /// </summary>
    [Theory]
    [InlineData( "missing" )]
    [InlineData( "expired" )]
    [InlineData( "inactive" )]
    [InlineData( "software" )]
    [InlineData( "method" )]
    public async Task UnusableImportJobIsRejected( string problem )
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create( importJobId: "job" );

        if ( problem == "expired" )
            kms.AddImportJob( "job", state: ImportJobState.Expired );
        else if ( problem == "inactive" )
            kms.AddImportJob( "job", state: ImportJobState.Unspecified );
        else if ( problem == "software" )
            kms.AddImportJob( "job", protection: ProtectionLevel.Software );
        else if ( problem == "method" )
            kms.AddImportJob( "job", method: ImportMethod.Unspecified );

        var ex = await Assert.ThrowsAnyAsync<Exception>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        Assert.IsType( problem == "method" ? typeof( NotSupportedException ) : typeof( InvalidOperationException ), ex );
        Assert.Contains( "importJobs/job", ex.Message );
        Assert.Contains( problem switch { "missing" => "does not exist", "expired" => "expired on", "inactive" => "not active", "software" => "Software", _ => "Unspecified" }, ex.Message );
        Assert.Null( kms.Created );
    }


    /// <summary />
    [Theory]
    [InlineData( "" )]
    [InlineData( "has space" )]
    [InlineData( "andalus-job\n" )]
    [InlineData( "projects/p/locations/l/keyRings/r/importJobs/job" )]
    [InlineData( "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" )]
    public void InvalidImportJobIdIsRejected( string id )
    {
        Assert.Throws<ArgumentException>( () => Create( importJobId: id ) );
    }


    /// <summary>
    /// A failed import reports Google's reason, and deletes the failed
    /// version and then the empty key.
    /// </summary>
    [Fact]
    public async Task ImportFailedReportsReason()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        kms.VersionStates.Enqueue( VersionState.ImportFailed );

        var ex = await Assert.ThrowsAsync<CryptographicException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        Assert.Contains( FakeKms.FailureReason, ex.Message );
        Assert.EndsWith( "/cryptoKeys/imp/cryptoKeyVersions/1", Assert.Single( kms.DeletedVersions ) );
        Assert.EndsWith( "/cryptoKeys/imp", Assert.Single( kms.DeletedKeys ) );
        Assert.Empty( kms.Destroyed );
    }


    /// <summary>
    /// When Google serves another public key, the imported version cannot be
    /// deleted: it is destroyed instead, and the key is kept.
    /// </summary>
    [Fact]
    public async Task ImportDestroysVersionWhenPublicKeyDiffers()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        kms.ServeOtherKey = true;

        await Assert.ThrowsAsync<CryptographicException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        Assert.EndsWith( "/cryptoKeys/imp/cryptoKeyVersions/1", Assert.Single( kms.Destroyed ) );
        Assert.Empty( kms.DeletedKeys );
    }


    /// <summary>
    /// A version in any state other than enabled cannot sign: the import fails,
    /// and the key, whose version is already gone, is deleted.
    /// </summary>
    [Fact]
    public async Task ImportRejectsVersionNotEnabled()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        kms.VersionStates.Enqueue( VersionState.Destroyed );

        var ex = await Assert.ThrowsAsync<InvalidOperationException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        Assert.Contains( "is Destroyed, not enabled", ex.Message );
        Assert.EndsWith( "/cryptoKeys/imp", Assert.Single( kms.DeletedKeys ) );
        Assert.Empty( kms.DeletedVersions );
        Assert.Empty( kms.Destroyed );
    }


    /// <summary>
    /// Google can neither delete nor destroy a version which is still pending
    /// import: cancelling the wait leaves it alone.
    /// </summary>
    [Fact]
    public async Task ImportCancelledWhilePendingIsNotCleanedUp()
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource( TestContext.Current.CancellationToken );
        var (p, kms) = Create();
        kms.VersionStates.Enqueue( VersionState.PendingImport );
        kms.OnImport = cts.Cancel;

        await Assert.ThrowsAnyAsync<OperationCanceledException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), cts.Token ) );

        Assert.Single( kms.Imports );
        Assert.Empty( kms.Destroyed );
        Assert.Empty( kms.DeletedVersions );
        Assert.Empty( kms.DeletedKeys );
    }


    /// <summary>
    /// When the cleanup fails too, the caller gets the reason for the failed
    /// import, not for the failed cleanup.
    /// </summary>
    [Fact]
    public async Task ImportFailureIsKeptWhenCleanupFails()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        kms.VersionStates.Enqueue( VersionState.ImportFailed );
        kms.FailDeletion = true;

        var ex = await Assert.ThrowsAsync<CryptographicException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = KeyType.EcdsaP256 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        Assert.Contains( FakeKms.FailureReason, ex.Message );
        Assert.Single( kms.DeletedVersions );
        Assert.Empty( kms.DeletedKeys );
    }


    /// <summary>
    /// Checked before anything is created: a failed import uses up the name.
    /// </summary>
    [Fact]
    public async Task ImportRejectsMismatchedKeyPair()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        var keyPair = new KeyPair()
        {
            KeyType = KeyType.EcdsaP256,
            PrivatePem = KeyPair.CreateKey( KeyType.EcdsaP256 ).PrivatePem,
            PublicPem = KeyPair.CreateKey( KeyType.EcdsaP256 ).PublicPem,
        };

        await Assert.ThrowsAsync<ArgumentException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = KeyType.EcdsaP256 }, keyPair, ct ) );
        await Assert.ThrowsAsync<ArgumentException>( () => p.ImportKeyPairAsync( new KeyCreationOptions() { KeyName = "imp", KeyType = KeyType.Rsa2048 }, KeyPair.CreateKey( KeyType.EcdsaP256 ), ct ) );

        Assert.Equal( 0, kms.GetImportJobCalls );
        Assert.Null( kms.Created );
    }


    /// <summary />
    [Fact]
    public async Task RemoveDestroysVersion()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();

        var result = await p.RemoveKeyPairAsync( Ref( KeyType.EcdsaP256 ), ct );

        Assert.Equal( VersionName, Assert.Single( kms.Destroyed ) );
        Assert.True( result.CompleteAsync!.IsCompletedSuccessfully );
    }


    /// <summary />
    [Fact]
    public async Task RemoveTwiceThrows()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, _) = Create();

        await p.RemoveKeyPairAsync( Ref( KeyType.EcdsaP256 ), ct );

        await Assert.ThrowsAsync<InvalidOperationException>( () => p.RemoveKeyPairAsync( Ref( KeyType.EcdsaP256 ), ct ) );
    }


    /// <summary />
    [Fact]
    public async Task RemoveClearsAlgorithmCache()
    {
        var ct = TestContext.Current.CancellationToken;
        var (p, kms) = Create();
        var key = await p.CreateKeyPairAsync( new KeyCreationOptions() { KeyName = "k", KeyType = KeyType.EcdsaP256 }, ct );

        await p.GetRequiredHashAlgorithmAsync( key, ct );
        Assert.Equal( 0, kms.GetPublicKeyCalls );

        await p.RemoveKeyPairAsync( key, ct );
        await p.GetRequiredHashAlgorithmAsync( key, ct );
        Assert.Equal( 1, kms.GetPublicKeyCalls );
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
    private static (ICryptoProvider Provider, FakeKms Kms) Create( Algorithm algorithm = Algorithm.Unspecified, string? importJobId = JobId )
    {
        var kms = new FakeKms() { Algorithm = algorithm };
        kms.AddImportJob( JobId );

        var p = new GoogleKmsCryptoProvider( new GoogleKmsCryptoProviderOptions()
        {
            ProjectId = "p",
            LocationId = "l",
            KeyRingId = "r",
            KmsClient = kms,
            ImportJobId = importJobId,
        } );

        return (p, kms);
    }


    /// <summary>
    /// In-memory KMS client: the generated convenience overloads all call these.
    /// </summary>
    private sealed class FakeKms : KeyManagementServiceClient
    {
        /// <summary>Wrapping keys by size, shared: RSA-4096 keys are slow to generate.</summary>
        private static readonly Lazy<RSA> WrappingKey3072 = new( () => RSA.Create( 3072 ) );
        private static readonly Lazy<RSA> WrappingKey4096 = new( () => RSA.Create( 4096 ) );

        public const string FailureReason = "Key material is malformed";

        /// <summary>Number of polls which report the import job as still generating.</summary>
        public int JobPendingPolls { get; set; }

        /// <summary>
        /// States reported by the import call and then by version polls, before
        /// the default behaviour.
        /// </summary>
        public Queue<VersionState> VersionStates { get; } = new();

        /// <summary>Serve another public key after an import.</summary>
        public bool ServeOtherKey { get; set; }

        /// <summary>Called on each import, before it returns.</summary>
        public Action? OnImport { get; set; }

        /// <summary>Reject the deletion of versions, once recorded.</summary>
        public bool FailDeletion { get; set; }

        public int GetImportJobCalls { get; private set; }

        /// <summary>Import jobs, by resource name.</summary>
        public Dictionary<string, ImportJob> ImportJobs { get; } = new();

        public List<ImportCryptoKeyVersionRequest> Imports { get; } = new();

        public List<string> Destroyed { get; } = new();

        public List<string> DeletedVersions { get; } = new();

        public List<string> DeletedKeys { get; } = new();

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

            var state = this.VersionStates.Count > 0
                ? this.VersionStates.Dequeue()
                : this.GetVersionCalls <= this.PendingPolls
                    ? VersionState.PendingGeneration
                    : VersionState.Enabled;

            return Task.FromResult( new CryptoKeyVersion()
            {
                Name = request.Name,
                State = state,
                Algorithm = this.Created?.CryptoKey.VersionTemplate.Algorithm ?? this.Algorithm,
            } );
        }


        /// <summary>
        /// Adds an import job in the fake key ring; by default one the
        /// provider can use.
        /// </summary>
        public void AddImportJob(
            string id,
            ImportMethod method = ImportMethod.RsaOaep3072Sha256Aes256,
            ProtectionLevel protection = ProtectionLevel.Hsm,
            ImportJobState state = ImportJobState.Active )
        {
            var name = $"projects/p/locations/l/keyRings/r/importJobs/{id}";

            this.ImportJobs[ name ] = new ImportJob()
            {
                Name = name,
                ImportMethod = method,
                ProtectionLevel = protection,
                State = state,
                ExpireTime = Timestamp.FromDateTime( state == ImportJobState.Expired ? DateTime.UtcNow.AddHours( -1 ) : DateTime.UtcNow.AddDays( 3 ) ),
                PublicKey = new ImportJob.Types.WrappingPublicKey() { Pem = WrappingKeyFor( method ).ExportSubjectPublicKeyInfoPem() },
            };
        }


        public override Task<ImportJob> GetImportJobAsync( GetImportJobRequest request, CallSettings? callSettings = null )
        {
            this.GetImportJobCalls++;

            if ( this.ImportJobs.TryGetValue( request.Name, out var stored ) == false )
                throw new RpcException( new Status( StatusCode.NotFound, $"{request.Name} not found" ) );

            var job = stored.Clone();

            if ( this.GetImportJobCalls <= this.JobPendingPolls )
            {
                job.State = ImportJobState.PendingGeneration;
                job.PublicKey = null;
            }

            return Task.FromResult( job );
        }


        /// <summary>
        /// Unwraps as the job's import method says: [RSA-OAEP(AES key)][AES-KWP(PKCS#8)]
        /// for the *_AES_256 methods, RSA-OAEP(PKCS#8) for the others.
        /// </summary>
        public override Task<CryptoKeyVersion> ImportCryptoKeyVersionAsync( ImportCryptoKeyVersionRequest request, CallSettings? callSettings = null )
        {
            this.Imports.Add( request );
            this.OnImport?.Invoke();

            var method = this.ImportJobs[ request.ImportJob ].ImportMethod;
            var wrappingKey = WrappingKeyFor( method );
            var padding = method.ToString().Contains( "Sha1", StringComparison.Ordinal ) ? RSAEncryptionPadding.OaepSHA1 : RSAEncryptionPadding.OaepSHA256;
            var wrapped = request.WrappedKey.ToByteArray();
            byte[] pkcs8;

            if ( method.ToString().EndsWith( "Aes256", StringComparison.Ordinal ) == true )
            {
                var size = wrappingKey.KeySize / 8;
                var aesKey = wrappingKey.Decrypt( wrapped[ ..size ], padding );

                var engine = new AesWrapPadEngine();
                engine.Init( false, new KeyParameter( aesKey ) );
                pkcs8 = engine.Unwrap( wrapped, size, wrapped.Length - size );
            }
            else
            {
                pkcs8 = wrappingKey.Decrypt( wrapped, padding );
            }


            AsymmetricAlgorithm key = request.Algorithm.ToString().StartsWith( "Ec", StringComparison.Ordinal ) ? ECDsa.Create() : RSA.Create();
            key.ImportPkcs8PrivateKey( pkcs8, out _ );

            this.Key = this.ServeOtherKey ? ECDsa.Create( ECCurve.NamedCurves.nistP256 ) : key;

            var state = this.VersionStates.Count > 0 ? this.VersionStates.Dequeue() : VersionState.Enabled;

            return Task.FromResult( new CryptoKeyVersion()
            {
                Name = $"{request.Parent}/cryptoKeyVersions/1",
                State = state,
                Algorithm = request.Algorithm,
                ImportFailureReason = state == VersionState.ImportFailed ? FailureReason : "",
            } );
        }


        public override Task<CryptoKeyVersion> DestroyCryptoKeyVersionAsync( DestroyCryptoKeyVersionRequest request, CallSettings? callSettings = null )
        {
            if ( this.Destroyed.Contains( request.Name ) == true )
                throw new RpcException( new Status( StatusCode.FailedPrecondition, "already destroyed" ) );

            this.Destroyed.Add( request.Name );

            return Task.FromResult( new CryptoKeyVersion() { Name = request.Name, State = VersionState.DestroyScheduled } );
        }


        public override Task<Operation<Empty, DeleteCryptoKeyVersionMetadata>> DeleteCryptoKeyVersionAsync( DeleteCryptoKeyVersionRequest request, CallSettings? callSettings = null )
        {
            this.DeletedVersions.Add( request.Name );

            if ( this.FailDeletion == true )
                throw new RpcException( new Status( StatusCode.PermissionDenied, "not allowed" ) );

            // The provider does not wait for the operation
            return Task.FromResult<Operation<Empty, DeleteCryptoKeyVersionMetadata>>( null! );
        }


        public override Task<Operation<Empty, DeleteCryptoKeyMetadata>> DeleteCryptoKeyAsync( DeleteCryptoKeyRequest request, CallSettings? callSettings = null )
        {
            this.DeletedKeys.Add( request.Name );

            return Task.FromResult<Operation<Empty, DeleteCryptoKeyMetadata>>( null! );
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


        private static RSA WrappingKeyFor( ImportMethod method )
        {
            return method.ToString().Contains( "4096", StringComparison.Ordinal ) ? WrappingKey4096.Value : WrappingKey3072.Value;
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
