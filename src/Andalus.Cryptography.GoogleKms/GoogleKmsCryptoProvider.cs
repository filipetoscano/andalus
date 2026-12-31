using Andalus.Cryptography.Internal;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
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
    /// algorithm never changes, so entries never need to be invalidated.
    /// </summary>
    private readonly ConcurrentDictionary<string, Algorithm> _algorithms = new();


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
    public Task<KeyReference> ImportKeyPairAsync( KeyCreationOptions options, KeyPair keyPair, CancellationToken cancellationToken = default )
    {
        // TODO: when implemented, create the import job's key with
        // MapKeyAlgorithm( options.KeyType, options.ResolveHashAlgorithm() ), as CreateKeyPairAsync does.
        throw new NotImplementedException();
    }


    /// <inheritdoc />
    public Task<RemoveResult> RemoveKeyPairAsync( KeyReference key, CancellationToken cancellationToken = default )
    {
        throw new NotImplementedException();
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


    /// <summary />
    private static byte[] ConvertPemToBytes( string pem )
    {
        var field = PemEncoding.Find( pem );

        if ( pem[ field.Label ] is not "PUBLIC KEY" )
            throw new InvalidOperationException( $"Expected 'PUBLIC KEY' PEM block, found '{pem[ field.Label ]}'." );

        return Convert.FromBase64String( pem[ field.Base64Data ] );
    }
}
