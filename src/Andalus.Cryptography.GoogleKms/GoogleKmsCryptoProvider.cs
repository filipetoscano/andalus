using Andalus.Cryptography.Internal;
using Google.Api.Gax.Grpc;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using Algorithm = Google.Cloud.Kms.V1.CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm;

namespace Andalus.Cryptography.GoogleKms;

/// <summary />
public class GoogleKmsCryptoProvider : ICryptoProvider
{
    private readonly KeyManagementServiceClient _kms;
    private readonly KeyRingName _keyRing;

    /// <summary>
    /// Algorithm of each key version, by version resource name. A version's
    /// algorithm never changes: entries are only dropped when the version
    /// is destroyed.
    /// </summary>
    private readonly ConcurrentDictionary<string, Algorithm> _algorithms = new();

    /// <summary>
    /// Import job reused across imports until it is about to expire, since
    /// import jobs cannot be deleted.
    /// </summary>
    private ImportJob? _importJob;
    private readonly SemaphoreSlim _importJobLock = new( 1, 1 );

    /// <summary />
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds( 500 );

    /// <summary>
    /// An import job is replaced this long before it expires, so that an
    /// import never races the expiry.
    /// </summary>
    private static readonly TimeSpan ImportJobMargin = TimeSpan.FromHours( 1 );


    /// <summary />
    public GoogleKmsCryptoProvider( GoogleKmsCryptoProviderOptions options )
    {
        _kms = options.KmsClient ?? KeyManagementServiceClient.Create();

        _keyRing = new KeyRingName(
            options.ProjectId,
            options.LocationId,
            options.KeyRingId );
    }


    /// <inheritdoc />
    public async Task<KeyReference> CreateKeyPairAsync(
        KeyCreationOptions options,
        CancellationToken cancellationToken = default )
    {
        var algorithm = MapKeyAlgorithm( options.KeyType, options.ResolveHashAlgorithm() );
        var protection = ProtectionLevel.Hsm;

        var cryptoKey = new CryptoKey
        {
            Purpose = CryptoKey.Types.CryptoKeyPurpose.AsymmetricSign,
            VersionTemplate = new CryptoKeyVersionTemplate
            {
                Algorithm = algorithm,
                ProtectionLevel = protection,
            },
            Labels = { options.Tags.ToDictionary( kv => kv.Key, kv => kv.Value ) },
        };

        if ( options.MomentExpiry.HasValue == true )
        {
            var ts = options.MomentExpiry.Value - DateTimeOffset.UtcNow;
            cryptoKey.DestroyScheduledDuration = Duration.FromTimeSpan( ts );
        }

        var created = await _kms.CreateCryptoKeyAsync(
            _keyRing,
            options.KeyName,
            cryptoKey,
            cancellationToken.ToCallSettings() ).ConfigureAwait( false );

        // The first version is created automatically
        var versionName = new CryptoKeyVersionName(
            _keyRing.ProjectId,
            _keyRing.LocationId,
            _keyRing.KeyRingId,
            options.KeyName,
            "1" );

        // Wait for the version to be enabled
        CryptoKeyVersion version;

        do
        {
            version = await _kms.GetCryptoKeyVersionAsync( versionName, cancellationToken.ToCallSettings() ).ConfigureAwait( false );

            if ( version.State == CryptoKeyVersion.Types.CryptoKeyVersionState.PendingGeneration )
                await Task.Delay( 500, cancellationToken ).ConfigureAwait( false );
        }
        while ( version.State == CryptoKeyVersion.Types.CryptoKeyVersionState.PendingGeneration );

        var keyRef = new KeyReference
        {
            KeyId = versionName.ToString(),
            KeyType = options.KeyType,
        };

        Remember( keyRef, version.Algorithm );

        return keyRef;
    }


    /// <inheritdoc />
    public async Task<byte[]> GetPublicKeyAsync( KeyReference key, CancellationToken cancellationToken = default )
    {
        var versionName = CryptoKeyVersionName.Parse( key.KeyId );
        var publicKey = await _kms.GetPublicKeyAsync( versionName, cancellationToken.ToCallSettings() ).ConfigureAwait( false );

        var pemBytes = ConvertPemToBytes( publicKey.Pem );

        return pemBytes;
    }


    /// <inheritdoc />
    /// <remarks>
    /// <para>
    /// Creates an import-only HSM key named <see cref="KeyCreationOptions.KeyName" />,
    /// whose version <c>1</c> holds the imported material. The private key is
    /// wrapped with <c>RSA_OAEP_3072_SHA256_AES_256</c>, using the public key of
    /// an import job which the provider creates on first use and reuses until
    /// it is about to expire. Import jobs cannot be deleted: they expire after
    /// three days.
    /// </para>
    /// <para>
    /// When the import fails after the key was created, the key is deleted (or
    /// its version destroyed) on a best-effort basis. Either way, Google never
    /// lets a key name be used again.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException">
    /// The key pair is not of <see cref="KeyCreationOptions.KeyType" />, or its
    /// two halves do not match.
    /// </exception>
    /// <exception cref="CryptographicException">Google KMS rejected the key material.</exception>
    public async Task<KeyReference> ImportKeyPairAsync(
        KeyCreationOptions options,
        KeyPair keyPair,
        CancellationToken cancellationToken = default )
    {
        if ( keyPair.KeyType != options.KeyType )
            throw new ArgumentException( $"The key pair is a {keyPair.KeyType} key, but {options.KeyType} was requested.", nameof( keyPair ) );

        var algorithm = MapKeyAlgorithm( options.KeyType, options.ResolveHashAlgorithm() );

        // Check locally first: a failed import uses up the key name for good
        var spki = KeyWrapping.GetMatchingPublicKey( keyPair );
        var pkcs8 = KeyWrapping.ToPkcs8Der( keyPair );

        try
        {
            var job = await GetImportJobAsync( cancellationToken ).ConfigureAwait( false );

            var keyName = new CryptoKeyName(
                _keyRing.ProjectId,
                _keyRing.LocationId,
                _keyRing.KeyRingId,
                options.KeyName );

            await _kms.CreateCryptoKeyAsync( new CreateCryptoKeyRequest()
            {
                ParentAsKeyRingName = _keyRing,
                CryptoKeyId = options.KeyName,
                CryptoKey = new CryptoKey()
                {
                    Purpose = CryptoKey.Types.CryptoKeyPurpose.AsymmetricSign,
                    ImportOnly = true,
                    VersionTemplate = new CryptoKeyVersionTemplate()
                    {
                        Algorithm = algorithm,
                        ProtectionLevel = job.ProtectionLevel,
                    },
                    Labels = { options.Tags.ToDictionary( kv => kv.Key, kv => kv.Value ) },
                },

                // So that the imported material is version 1
                SkipInitialVersionCreation = true,
            }, cancellationToken.ToCallSettings() ).ConfigureAwait( false );

            CryptoKeyVersion? version = null;

            try
            {
                byte[] wrappedKey;

                using ( var wrappingKey = RSA.Create() )
                {
                    wrappingKey.ImportFromPem( job.PublicKey.Pem );
                    wrappedKey = KeyWrapping.RsaAesKeyWrap( pkcs8, wrappingKey );
                }

                version = await _kms.ImportCryptoKeyVersionAsync( new ImportCryptoKeyVersionRequest()
                {
                    ParentAsCryptoKeyName = keyName,
                    ImportJob = job.Name,
                    Algorithm = algorithm,
                    WrappedKey = ByteString.CopyFrom( wrappedKey ),
                }, cancellationToken.ToCallSettings() ).ConfigureAwait( false );

                while ( version.State == CryptoKeyVersion.Types.CryptoKeyVersionState.PendingImport )
                {
                    await Task.Delay( PollInterval, cancellationToken ).ConfigureAwait( false );
                    version = await _kms.GetCryptoKeyVersionAsync( version.CryptoKeyVersionName, cancellationToken.ToCallSettings() ).ConfigureAwait( false );
                }

                if ( version.State == CryptoKeyVersion.Types.CryptoKeyVersionState.ImportFailed )
                    throw new CryptographicException( $"Google KMS could not import key '{options.KeyName}': {version.ImportFailureReason}" );

                if ( version.State != CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled )
                    throw new InvalidOperationException( $"Imported key version '{version.Name}' is {version.State}, not enabled." );

                var publicKey = await _kms.GetPublicKeyAsync( version.CryptoKeyVersionName, cancellationToken.ToCallSettings() ).ConfigureAwait( false );

                if ( NormalizePublicKey( options.KeyType, ConvertPemToBytes( publicKey.Pem ) ).AsSpan().SequenceEqual( spki ) == false )
                    throw new CryptographicException( $"The public key of imported key version '{version.Name}' does not match the key pair." );

                var keyRef = new KeyReference()
                {
                    KeyId = version.Name,
                    KeyType = options.KeyType,
                };

                Remember( keyRef, version.Algorithm );

                return keyRef;
            }
            catch
            {
                await CleanUpFailedImportAsync( keyName, version ).ConfigureAwait( false );
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory( pkcs8 );
        }
    }


    /// <inheritdoc />
    /// <remarks>
    /// Schedules the key version for destruction: it stops signing at once,
    /// and can be restored in Google Cloud until the key's destroy-scheduled
    /// duration (30 days by default) ends. The key itself, and its name,
    /// remain.
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    /// The key version is already scheduled for destruction, or destroyed.
    /// </exception>
    public async Task<RemoveResult> RemoveKeyPairAsync( KeyReference key, CancellationToken cancellationToken = default )
    {
        var versionName = CryptoKeyVersionName.Parse( key.KeyId );

        try
        {
            await _kms.DestroyCryptoKeyVersionAsync( versionName, cancellationToken.ToCallSettings() ).ConfigureAwait( false );
        }
        catch ( RpcException ex ) when ( ex.StatusCode == StatusCode.FailedPrecondition )
        {
            throw new InvalidOperationException( $"Key version '{key.KeyId}' is already scheduled for destruction, or destroyed.", ex );
        }

        _algorithms.TryRemove( key.KeyId, out _ );

        // The version is unusable as soon as the call returns
        return new RemoveResult()
        {
            CompleteAsync = Task.CompletedTask,
        };
    }


    /// <inheritdoc />
    public async Task<SignResult> SignHashAsync(
        KeyReference key,
        ReadOnlyMemory<byte> hash,
        HashAlgorithmName hashAlgorithm,
        CancellationToken cancellationToken = default )
    {
        var algorithm = await GetAlgorithmAsync( key, cancellationToken ).ConfigureAwait( false );
        var required = DescribeAlgorithm( algorithm ).HashAlgorithm;

        if ( required.HasValue == true && required.Value != hashAlgorithm )
            throw new ArgumentException( $"Google KMS key '{key}' only signs {required.Value.Name} digests, but {hashAlgorithm.Name} was given.", nameof( hashAlgorithm ) );

        var request = new AsymmetricSignRequest()
        {
            CryptoKeyVersionName = CryptoKeyVersionName.Parse( key.KeyId ),
        };

        // Raw PKCS#1 keys apply the padding only: the caller supplies the DigestInfo
        if ( required.HasValue == true )
            request.Digest = WrapDigest( hash, hashAlgorithm );
        else
            request.Data = ByteString.CopyFrom( DigestInfo.Encode( hashAlgorithm, hash.Span ) );

        var response = await _kms.AsymmetricSignAsync(
            request,
            cancellationToken.ToCallSettings() ).ConfigureAwait( false );

        return new SignResult
        {
            KeyVersion = response.Name,
            Signature = response.Signature.ToByteArray(),
        };
    }


    /// <inheritdoc />
    public async Task<bool> VerifyHashAsync(
        KeyReference key,
        ReadOnlyMemory<byte> hash,
        ReadOnlyMemory<byte> signature,
        HashAlgorithmName hashAlgorithm,
        CancellationToken cancellationToken = default )
    {
        var versionName = CryptoKeyVersionName.Parse( key.KeyId );
        var family = key.KeyType.Family();

        // Retrieve the public key from KMS
        var publicKey = await _kms.GetPublicKeyAsync(
            versionName,
            cancellationToken.ToCallSettings() ).ConfigureAwait( false );

        // Rejects PSS keys and a mismatched key type, and fills the cache
        Remember( key, publicKey.Algorithm );

        var pemBytes = ConvertPemToBytes( publicKey.Pem );

        if ( family == KeyFamily.Ecdsa )
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo( pemBytes, out _ );

            return ecdsa.VerifyHash(
                hash.Span,
                signature.Span,
                DSASignatureFormat.Rfc3279DerSequence );
        }
        else
        {
            using var rsa = RSA.Create();
            rsa.ImportSubjectPublicKeyInfo( pemBytes, out _ );

            return rsa.VerifyHash(
                hash.ToArray(),
                signature.ToArray(),
                hashAlgorithm,
                RSASignaturePadding.Pkcs1 );
        }
    }


    /// <inheritdoc />
    /// <remarks>
    /// The hash is part of the key version algorithm, which is read from the
    /// service (once per key version) rather than inferred from the key type:
    /// keys created outside this library are reported correctly. Raw PKCS#1
    /// keys have no required hash.
    /// </remarks>
    public async ValueTask<HashAlgorithmName?> GetRequiredHashAlgorithmAsync(
        KeyReference key,
        CancellationToken cancellationToken = default )
    {
        var algorithm = await GetAlgorithmAsync( key, cancellationToken ).ConfigureAwait( false );

        return DescribeAlgorithm( algorithm ).HashAlgorithm;
    }


    /// <summary>
    /// Gets the algorithm of the key version, from the cache or the service.
    /// </summary>
    /// <remarks>
    /// Read from the public key rather than the key version: GetPublicKey only
    /// needs <c>cloudkms.cryptoKeyVersions.viewPublicKey</c> (as in
    /// <c>roles/cloudkms.signerVerifier</c>), which signing callers already need
    /// for CSRs and verification, while GetCryptoKeyVersion needs <c>.get</c>.
    /// </remarks>
    private async ValueTask<Algorithm> GetAlgorithmAsync( KeyReference key, CancellationToken cancellationToken )
    {
        if ( _algorithms.TryGetValue( key.KeyId, out var algorithm ) == true )
        {
            CheckKeyType( key, algorithm );
            return algorithm;
        }

        var publicKey = await _kms.GetPublicKeyAsync(
            CryptoKeyVersionName.Parse( key.KeyId ),
            cancellationToken.ToCallSettings() ).ConfigureAwait( false );

        return Remember( key, publicKey.Algorithm );
    }


    /// <summary>
    /// Checks the algorithm against the key reference, then caches it.
    /// </summary>
    private Algorithm Remember( KeyReference key, Algorithm algorithm )
    {
        CheckKeyType( key, algorithm );
        _algorithms[ key.KeyId ] = algorithm;

        return algorithm;
    }


    /// <summary>
    /// Rejects a key reference whose key type does not match the key version.
    /// </summary>
    private static void CheckKeyType( KeyReference key, Algorithm algorithm )
    {
        var actual = DescribeAlgorithm( algorithm ).KeyType;

        if ( actual != key.KeyType )
            throw new ArgumentException( $"Key reference '{key}' is for a {key.KeyType} key, but the Google KMS key version is {algorithm} ({actual}).", nameof( key ) );
    }


    /// <summary>
    /// Signing algorithms which this provider supports, with the key type and
    /// the hash which each binds the key to (<c>null</c>: raw PKCS#1, any hash).
    /// </summary>
    /// <remarks>
    /// Single source for both directions: creating a key (<see cref="MapKeyAlgorithm" />)
    /// and reading one (<see cref="DescribeAlgorithm" />).
    /// </remarks>
    private static readonly Dictionary<Algorithm, (KeyType KeyType, HashAlgorithmName? HashAlgorithm)> _supported = new()
    {
        [ Algorithm.EcSignP256Sha256 ] = (KeyType.EcdsaP256, HashAlgorithmName.SHA256),
        [ Algorithm.EcSignP384Sha384 ] = (KeyType.EcdsaP384, HashAlgorithmName.SHA384),
        [ Algorithm.EcSignSecp256K1Sha256 ] = (KeyType.EcdsaSecp256k1, HashAlgorithmName.SHA256),

        [ Algorithm.RsaSignPkcs12048Sha256 ] = (KeyType.Rsa2048, HashAlgorithmName.SHA256),
        [ Algorithm.RsaSignPkcs13072Sha256 ] = (KeyType.Rsa3072, HashAlgorithmName.SHA256),
        [ Algorithm.RsaSignPkcs14096Sha256 ] = (KeyType.Rsa4096, HashAlgorithmName.SHA256),
        [ Algorithm.RsaSignPkcs14096Sha512 ] = (KeyType.Rsa4096, HashAlgorithmName.SHA512),

        [ Algorithm.RsaSignRawPkcs12048 ] = (KeyType.Rsa2048, null),
        [ Algorithm.RsaSignRawPkcs13072 ] = (KeyType.Rsa3072, null),
        [ Algorithm.RsaSignRawPkcs14096 ] = (KeyType.Rsa4096, null),
    };


    /// <summary>
    /// Key version algorithm to create for a key type and hash.
    /// </summary>
    /// <remarks>
    /// Only hash-bound algorithms are chosen: raw PKCS#1 keys would accept any
    /// DigestInfo, giving up the service-side guarantee on the hash.
    /// </remarks>
    internal static Algorithm MapKeyAlgorithm( KeyType keyType, HashAlgorithmName hashAlgorithm )
    {
        foreach ( var (algorithm, d) in _supported )
        {
            if ( d.KeyType == keyType && d.HashAlgorithm == hashAlgorithm )
                return algorithm;
        }

        var options = _supported.Values
            .Where( x => x.KeyType == keyType && x.HashAlgorithm.HasValue == true )
            .Select( x => x.HashAlgorithm!.Value.Name )
            .ToList();

        if ( options.Count == 0 )
            throw new NotSupportedException( $"Key type '{keyType}' is not supported by Google KMS." );

        throw new NotSupportedException( $"Google KMS has no {keyType} algorithm for {hashAlgorithm.Name}: use {string.Join( " or ", options )}." );
    }


    /// <summary>
    /// Key type and bound hash of a key version algorithm.
    /// </summary>
    internal static (KeyType KeyType, HashAlgorithmName? HashAlgorithm) DescribeAlgorithm( Algorithm algorithm )
    {
        if ( _supported.TryGetValue( algorithm, out var d ) == true )
            return d;

        if ( algorithm.ToString().StartsWith( "RsaSignPss", StringComparison.Ordinal ) == true )
            throw new NotSupportedException( $"Google KMS algorithm '{algorithm}' is RSA-PSS: only PKCS#1 v1.5 RSA signatures are supported." );

        throw new NotSupportedException( $"Google KMS algorithm '{algorithm}' is not a supported signing algorithm." );
    }


    /// <summary />
    private static Digest WrapDigest( ReadOnlyMemory<byte> hash, HashAlgorithmName hashAlgorithm )
    {
        var digest = new Digest();

        switch ( hashAlgorithm.Name )
        {
            case "SHA256":
                digest.Sha256 = ByteString.CopyFrom( hash.Span );
                break;

            case "SHA384":
                digest.Sha384 = ByteString.CopyFrom( hash.Span );
                break;

            case "SHA512":
                digest.Sha512 = ByteString.CopyFrom( hash.Span );
                break;

            default:
                throw new NotSupportedException( $"Hash algorithm '{hashAlgorithm.Name}' is not supported." );
        }

        return digest;
    }


    /// <summary>
    /// Returns an active import job, creating one when there is none or the
    /// current one is about to expire.
    /// </summary>
    private async Task<ImportJob> GetImportJobAsync( CancellationToken cancellationToken )
    {
        await _importJobLock.WaitAsync( cancellationToken ).ConfigureAwait( false );

        try
        {
            if ( _importJob != null && _importJob.ExpireTime.ToDateTime() - DateTime.UtcNow > ImportJobMargin )
                return _importJob;

            _importJob = null;

            var job = await _kms.CreateImportJobAsync( new CreateImportJobRequest()
            {
                ParentAsKeyRingName = _keyRing,
                ImportJobId = $"andalus-{Guid.NewGuid():N}",
                ImportJob = new ImportJob()
                {
                    ImportMethod = ImportJob.Types.ImportMethod.RsaOaep3072Sha256Aes256,
                    ProtectionLevel = ProtectionLevel.Hsm,
                },
            }, cancellationToken.ToCallSettings() ).ConfigureAwait( false );

            // The wrapping key is generated in the HSM
            while ( job.State == ImportJob.Types.ImportJobState.PendingGeneration )
            {
                await Task.Delay( PollInterval, cancellationToken ).ConfigureAwait( false );
                job = await _kms.GetImportJobAsync( job.ImportJobName, cancellationToken.ToCallSettings() ).ConfigureAwait( false );
            }

            if ( job.State != ImportJob.Types.ImportJobState.Active )
                throw new InvalidOperationException( $"Google KMS import job '{job.Name}' is {job.State}, not active." );

            _importJob = job;

            return job;
        }
        finally
        {
            _importJobLock.Release();
        }
    }


    /// <summary>
    /// Removes what a failed import left behind, on a best-effort basis.
    /// </summary>
    private async Task CleanUpFailedImportAsync( CryptoKeyName keyName, CryptoKeyVersion? version )
    {
        try
        {
            var state = version?.State;

            if ( state == CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled )
            {
                // Imported material cannot be deleted, only destroyed
                await _kms.DestroyCryptoKeyVersionAsync( version!.CryptoKeyVersionName, CallSettings.FromCancellationToken( CancellationToken.None ) ).ConfigureAwait( false );
                return;
            }

            // A version still pending import can neither be deleted nor destroyed
            if ( state == CryptoKeyVersion.Types.CryptoKeyVersionState.PendingImport )
                return;

            // A key can only be deleted once it has no versions left
            if ( state == CryptoKeyVersion.Types.CryptoKeyVersionState.ImportFailed )
                await _kms.DeleteCryptoKeyVersionAsync( version!.CryptoKeyVersionName, CallSettings.FromCancellationToken( CancellationToken.None ) ).ConfigureAwait( false );

            await _kms.DeleteCryptoKeyAsync( keyName, CallSettings.FromCancellationToken( CancellationToken.None ) ).ConfigureAwait( false );
        }
        catch
        {
            // Ignore: the original exception matters more
        }
    }


    /// <summary>
    /// Re-encodes a DER SubjectPublicKeyInfo, so that encoding differences do
    /// not matter when comparing keys.
    /// </summary>
    private static byte[] NormalizePublicKey( KeyType keyType, byte[] spki )
    {
        using AsymmetricAlgorithm key = keyType.Family() == KeyFamily.Ecdsa ? ECDsa.Create() : RSA.Create();
        key.ImportSubjectPublicKeyInfo( spki, out _ );

        return key.ExportSubjectPublicKeyInfo();
    }


    /// <summary />
    private static byte[] ConvertPemToBytes( string pem )
    {
        var field = PemEncoding.Find( pem );

        if ( pem[ field.Label ] is not "PUBLIC KEY" )
            throw new InvalidOperationException( $"Expected 'PUBLIC KEY' PEM block, found '{pem[ field.Label ]}'." );

        return Convert.FromBase64String( pem[ field.Base64Data ] );
    }
}
