using Andalus.Cryptography.Internal;
using Azure;
using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using KvKeyType = Azure.Security.KeyVault.Keys.KeyType;

namespace Andalus.Cryptography.KeyVault;

/// <summary />
public class KeyVaultCryptoProvider : ICryptoProvider
{
    private readonly KeyClient _kc;
    private readonly string? _keyExchangeKeyName;

    /// <summary>
    /// Clients which have signed, by key id. A client gets the key from Key Vault
    /// before it first signs: with a new one, each signature takes two requests.
    /// </summary>
    private readonly ConcurrentDictionary<string, CryptographyClient> _signers = new();


    /// <summary />
    public KeyVaultCryptoProvider( KeyVaultCryptoProviderOptions options )
    {
        _kc = new KeyClient( options.VaultId, options.TokenCredential ?? new DefaultAzureCredential() );
        _keyExchangeKeyName = options.KeyExchangeKeyName;
    }


    /// <summary>
    /// Provider over the given client: lets tests run against a fake Key Vault.
    /// </summary>
    internal KeyVaultCryptoProvider( KeyClient client, string? keyExchangeKeyName = null )
    {
        _kc = client;
        _keyExchangeKeyName = keyExchangeKeyName;
    }


    /// <inheritdoc />
    public async Task<KeyReference> CreateKeyPairAsync( KeyCreationOptions options, CancellationToken cancellationToken = default )
    {
        CheckHashAlgorithm( options.KeyType, options.ResolveHashAlgorithm() );

        KeyVaultKey key = options.KeyType.Family() == KeyFamily.Ecdsa
            ? await CreateEcKeyAsync( options, MapCurve( options.KeyType ), cancellationToken ).ConfigureAwait( false )
            : await CreateRsaKeyAsync( options, MapKeySize( options.KeyType ), cancellationToken ).ConfigureAwait( false );

        return new KeyReference()
        {
            KeyId = key.Id.ToString(),
            KeyType = options.KeyType,
        };
    }


    /// <inheritdoc />
    public async Task<byte[]> GetPublicKeyAsync( KeyReference key, CancellationToken cancellationToken = default )
    {
        var family = key.KeyType.Family();
        var kid = new KeyVaultKeyIdentifier( new Uri( key.KeyId ) );

        var kv = await _kc.GetKeyAsync( kid.Name, kid.Version, cancellationToken ).ConfigureAwait( false );

        if ( family == KeyFamily.Ecdsa )
        {
            using var ecdsa = kv.Value.Key.ToECDsa( false );
            return ecdsa.ExportSubjectPublicKeyInfo();
        }
        else
        {
            using var rsa = kv.Value.Key.ToRSA( false );
            return rsa.ExportSubjectPublicKeyInfo();
        }
    }


    /// <inheritdoc />
    /// <remarks>
    /// When <see cref="KeyVaultCryptoProviderOptions.KeyExchangeKeyName" /> is
    /// set, the private key is wrapped for the vault's HSM ("Bring Your Own
    /// Key"), and the key is imported as HSM-protected whatever
    /// <see cref="KeyCreationOptions.HardwareProtected" /> says. Otherwise the
    /// private key is sent as a JSON Web Key, protected only by TLS.
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    /// The Key Exchange Key does not exist, or cannot be used for import.
    /// </exception>
    public async Task<KeyReference> ImportKeyPairAsync( KeyCreationOptions options, KeyPair keyPair, CancellationToken cancellationToken = default )
    {
        CheckHashAlgorithm( options.KeyType, options.ResolveHashAlgorithm() );

        // Checks the key pair's curve or size, however it is sent
        var jwk = ToJsonWebKey( options.KeyType, keyPair );
        byte[]? spki = null;

        if ( _keyExchangeKeyName != null )
        {
            spki = KeyWrapping.GetMatchingPublicKey( keyPair );
            jwk = await WrapForHsmAsync( options.KeyType, keyPair, _keyExchangeKeyName, cancellationToken ).ConfigureAwait( false );
        }

        var importOptions = new ImportKeyOptions( options.KeyName, jwk )
        {
            // A wrapped key can only be imported into an HSM
            HardwareProtected = spki != null || options.HardwareProtected,
        };

        importOptions.Properties.Enabled = true;
        importOptions.Properties.ExpiresOn = options.MomentExpiry;
        importOptions.Properties.Exportable = options.Exportable;
        ApplyMetadata( importOptions.Properties.Tags, options.Tags );

        var key = await _kc.ImportKeyAsync( importOptions, cancellationToken ).ConfigureAwait( false );

        if ( spki != null && PublicKeyOf( options.KeyType, key.Value.Key ).AsSpan().SequenceEqual( spki ) == false )
            throw new CryptographicException( $"The public key of imported key '{key.Value.Id}' does not match the key pair." );

        return new KeyReference()
        {
            KeyId = key.Value.Id.ToString(),
            KeyType = options.KeyType,
        };
    }


    /// <inheritdoc />
    public async Task<RemoveResult> RemoveKeyPairAsync( KeyReference key, CancellationToken cancellationToken = default )
    {
        var kid = new KeyVaultKeyIdentifier( new Uri( key.KeyId ) );

        var op = await _kc.StartDeleteKeyAsync( kid.Name, cancellationToken ).ConfigureAwait( false );
        _signers.TryRemove( key.KeyId, out _ );

        return new RemoveResult()
        {
            CompleteAsync = op.WaitForCompletionAsync( cancellationToken ).AsTask(),
        };
    }


    /// <inheritdoc />
    public async Task<SignResult> SignHashAsync(
        KeyReference key,
        ReadOnlyMemory<byte> hash,
        HashAlgorithmName hashAlgorithm,
        CancellationToken cancellationToken = default )
    {
        var family = key.KeyType.Family();
        var bytes = hash.ToArray();
        var sigAlgo = ToSignatureAlgorithm( key.KeyType, hashAlgorithm );

        if ( family == KeyFamily.Ecdsa )
            CheckHashAlgorithm( key.KeyType, hashAlgorithm );


        /*
         * 
         */
        var kid = new KeyVaultKeyIdentifier( new Uri( key.KeyId ) );
        var client = _signers.GetValueOrDefault( key.KeyId ) ?? _kc.GetCryptographyClient( kid.Name, kid.Version );
        var result = await client.SignAsync( sigAlgo, bytes, cancellationToken ).ConfigureAwait( false );

        // Without a version, the key which the client got may no longer be the current one
        if ( string.IsNullOrEmpty( kid.Version ) == false )
            _signers.TryAdd( key.KeyId, client );


        /*
         * 
         */
        byte[] signature;

        if ( family == KeyFamily.Ecdsa )
            signature = SignatureFormat.ConvertIeeeP1363ToDer( result.Signature, key.KeyType.CurveOrder() );
        else
            signature = result.Signature;

        return new SignResult()
        {
            KeyVersion = kid.Version,
            Signature = signature,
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
        var family = key.KeyType.Family();
        var hashBytes = hash.ToArray();
        var signBytes = signature.ToArray();
        var sigAlgo = ToSignatureAlgorithm( key.KeyType, hashAlgorithm );

        if ( family == KeyFamily.Ecdsa )
        {
            CheckHashAlgorithm( key.KeyType, hashAlgorithm );

            // A signature which is not valid DER is simply not a valid signature
            try
            {
                signBytes = SignatureFormat.ConvertDerToIeeeP1363( signBytes, key.KeyType.CurveOrder() );
            }
            catch ( ArgumentException )
            {
                return false;
            }
        }


        /*
         * 
         */
        var kid = new KeyVaultKeyIdentifier( new Uri( key.KeyId ) );
        var client = _kc.GetCryptographyClient( kid.Name, kid.Version );
        var result = await client.VerifyAsync( sigAlgo, hashBytes, signBytes, cancellationToken ).ConfigureAwait( false );

        return result.IsValid;
    }


    /// <inheritdoc />
    /// <remarks>
    /// For ECDsa keys, KeyVault follows RFC 7518 (JWA) where the ES* algorithms pair
    /// the key/curve with the hash algorithm. This is not the case with RSA, where
    /// any hash can be used regardless of the key size.
    /// </remarks>
    public ValueTask<HashAlgorithmName?> GetRequiredHashAlgorithmAsync(
        KeyReference key,
        CancellationToken cancellationToken = default )
    {
        return ValueTask.FromResult( MapRequiredHashAlgorithm( key.KeyType ) );
    }


    /// <summary />
    private static HashAlgorithmName? MapRequiredHashAlgorithm( KeyType keyType )
    {
        return keyType switch
        {
            KeyType.EcdsaP256 => HashAlgorithmName.SHA256,
            KeyType.EcdsaSecp256k1 => HashAlgorithmName.SHA256,
            KeyType.EcdsaP384 => HashAlgorithmName.SHA384,
            KeyType.EcdsaP521 => HashAlgorithmName.SHA512,
            _ => null,
        };
    }


    /// <summary>
    /// Converts the key pair to a JSON Web Key with its private parameters,
    /// after checking its curve or size against <paramref name="keyType" />.
    /// </summary>
    /// <remarks>
    /// From the PEM, so that any private key format is accepted: SEC1 and
    /// PKCS#1 (as created by KeyPair.CreateKey) as well as PKCS#8.
    /// </remarks>
    private static JsonWebKey ToJsonWebKey( KeyType keyType, KeyPair keyPair )
    {
        if ( keyType.Family() == KeyFamily.Ecdsa )
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem( keyPair.PrivatePem );

            var jwk = new JsonWebKey( ecdsa, includePrivateParameters: true );

            // Key Vault would import a key on another curve: every signature would then fail
            if ( jwk.CurveName != MapCurve( keyType ) )
                throw new ArgumentException( $"Key pair is on curve {jwk.CurveName}, not that of {keyType}.", nameof( keyPair ) );

            return jwk;
        }
        else
        {
            using var rsa = RSA.Create();
            rsa.ImportFromPem( keyPair.PrivatePem );

            if ( rsa.KeySize != MapKeySize( keyType ) )
                throw new ArgumentException( $"Key pair is a {rsa.KeySize}-bit RSA key, not {keyType}.", nameof( keyPair ) );

            return new JsonWebKey( rsa, includePrivateParameters: true );
        }
    }


    /// <summary>
    /// Wraps the private key with the Key Exchange Key, as the BYOK
    /// specification describes: <c>CKM_RSA_AES_KEY_WRAP</c> with RSA-OAEP-SHA1,
    /// over the PKCS#8 DER private key, in a JSON transfer blob.
    /// </summary>
    private async Task<JsonWebKey> WrapForHsmAsync( KeyType keyType, KeyPair keyPair, string keyExchangeKeyName, CancellationToken cancellationToken )
    {
        var kek = await GetKeyExchangeKeyAsync( keyExchangeKeyName, cancellationToken ).ConfigureAwait( false );
        var pkcs8 = KeyWrapping.ToPkcs8Der( keyPair );
        byte[] ciphertext;

        try
        {
            using var wrappingKey = kek.Key.ToRSA( includePrivateParameters: false );
            ciphertext = KeyWrapping.RsaAesKeyWrap( pkcs8, wrappingKey, RSAEncryptionPadding.OaepSHA1 );
        }
        finally
        {
            CryptographicOperations.ZeroMemory( pkcs8 );
        }

        using var blob = new MemoryStream();

        using ( var writer = new Utf8JsonWriter( blob ) )
        {
            writer.WriteStartObject();
            writer.WriteString( "schema_version", "1.0.0" );
            writer.WriteStartObject( "header" );
            writer.WriteString( "kid", kek.Id.ToString() );
            writer.WriteString( "alg", "dir" );
            writer.WriteString( "enc", "CKM_RSA_AES_KEY_WRAP" );
            writer.WriteEndObject();
            writer.WriteString( "ciphertext", Base64Url.EncodeToString( ciphertext ) );
            writer.WriteString( "generator", "Andalus.Cryptography.KeyVault" );
            writer.WriteEndObject();
        }

        var family = keyType.Family();

        var jwk = new JsonWebKey( [ KeyOperation.Sign, KeyOperation.Verify ] )
        {
            KeyType = family == KeyFamily.Ecdsa ? KvKeyType.EcHsm : KvKeyType.RsaHsm,
            T = blob.ToArray(),
        };

        if ( family == KeyFamily.Ecdsa )
            jwk.CurveName = MapCurve( keyType );

        return jwk;
    }


    /// <summary>
    /// Fetches the latest version of the Key Exchange Key, and checks that it
    /// can be used for import. It is never created.
    /// </summary>
    private async Task<KeyVaultKey> GetKeyExchangeKeyAsync( string name, CancellationToken cancellationToken )
    {
        KeyVaultKey kek;

        try
        {
            kek = ( await _kc.GetKeyAsync( name, cancellationToken: cancellationToken ).ConfigureAwait( false ) ).Value;
        }
        catch ( RequestFailedException ex ) when ( ex.Status == 404 )
        {
            throw new InvalidOperationException( $"Key exchange key '{name}' does not exist in the vault: create an RSA-HSM key with 'import' as its only operation.", ex );
        }

        var now = DateTimeOffset.UtcNow;

        var problem =
            kek.KeyType != KvKeyType.RsaHsm ? "is not an RSA-HSM key"
            : kek.KeyOperations.SequenceEqual( [ KeyOperation.Import ] ) == false ? "does not have 'import' as its only operation"
            : kek.Properties.Enabled == false ? "is disabled"
            : kek.Properties.ExpiresOn <= now ? "has expired"
            : kek.Properties.NotBefore > now ? "is not valid yet"
            : null;

        if ( problem != null )
            throw new InvalidOperationException( $"Key exchange key '{kek.Id}' {problem}." );

        return kek;
    }


    /// <summary />
    private static byte[] PublicKeyOf( KeyType keyType, JsonWebKey jwk )
    {
        using AsymmetricAlgorithm key = keyType.Family() == KeyFamily.Ecdsa
            ? jwk.ToECDsa( includePrivateParameters: false )
            : jwk.ToRSA( includePrivateParameters: false );

        return key.ExportSubjectPublicKeyInfo();
    }


    /// <summary />
    private static KeyCurveName MapCurve( KeyType keyType ) => keyType switch
    {
        KeyType.EcdsaP256 => KeyCurveName.P256,
        KeyType.EcdsaP384 => KeyCurveName.P384,
        KeyType.EcdsaP521 => KeyCurveName.P521,
        KeyType.EcdsaSecp256k1 => KeyCurveName.P256K,
        _ => throw new NotSupportedException( $"Key type '{keyType}' is not supported." ),
    };


    /// <summary />
    private static int MapKeySize( KeyType keyType ) => keyType switch
    {
        KeyType.Rsa2048 => 2048,
        KeyType.Rsa3072 => 3072,
        KeyType.Rsa4096 => 4096,
        _ => throw new NotSupportedException( $"Key type '{keyType}' is not supported." ),
    };


    /// <summary />
    private static void CheckHashAlgorithm( KeyType keyType, HashAlgorithmName hashAlgorithm )
    {
        var required = MapRequiredHashAlgorithm( keyType );

        if ( required.HasValue == true && required.Value != hashAlgorithm )
            throw new ArgumentOutOfRangeException( nameof( hashAlgorithm ), hashAlgorithm.Name, $"KeyVault requires {required.Value.Name} for {keyType} keys" );
    }


    /// <summary />
    private async Task<KeyVaultKey> CreateEcKeyAsync(
        KeyCreationOptions options,
        KeyCurveName curve,
        CancellationToken cancellationToken )
    {
        var ecOptions = new CreateEcKeyOptions( options.KeyName, hardwareProtected: options.HardwareProtected )
        {
            CurveName = curve,
            Enabled = true,
            ExpiresOn = options.MomentExpiry,
            Exportable = options.Exportable,
        };

        ApplyMetadata( ecOptions.Tags, options.Tags );

        return await _kc.CreateEcKeyAsync( ecOptions, cancellationToken ).ConfigureAwait( false );
    }


    /// <summary />
    private async Task<KeyVaultKey> CreateRsaKeyAsync(
        KeyCreationOptions options,
        int keySize,
        CancellationToken cancellationToken )
    {
        var rsaOptions = new CreateRsaKeyOptions( options.KeyName, hardwareProtected: options.HardwareProtected )
        {
            KeySize = keySize,
            Enabled = true,
            ExpiresOn = options.MomentExpiry,
            Exportable = options.Exportable,
        };

        ApplyMetadata( rsaOptions.Tags, options.Tags );

        return await _kc.CreateRsaKeyAsync( rsaOptions, cancellationToken ).ConfigureAwait( false );
    }


    /// <summary />
    private static SignatureAlgorithm ToSignatureAlgorithm( KeyType keyType, HashAlgorithmName hashAlgorithm )
    {
        var family = keyType.Family();

        if ( family == KeyFamily.Ecdsa )
        {
            return keyType switch
            {
                KeyType.EcdsaP256 => SignatureAlgorithm.ES256,
                KeyType.EcdsaP384 => SignatureAlgorithm.ES384,
                KeyType.EcdsaP521 => SignatureAlgorithm.ES512,
                KeyType.EcdsaSecp256k1 => SignatureAlgorithm.ES256K,
                _ => throw new NotSupportedException( $"Key type '{keyType}' is not supported." ),
            };
        }
        else
        {
            return hashAlgorithm.Name switch
            {
                "SHA256" => SignatureAlgorithm.RS256,
                "SHA384" => SignatureAlgorithm.RS384,
                "SHA512" => SignatureAlgorithm.RS512,
                _ => throw new NotSupportedException( $"Hash algorithm '{hashAlgorithm.Name}' is not supported." ),
            };
        }
    }


    /// <summary />
    private static void ApplyMetadata( IDictionary<string, string> into, IDictionary<string, string> metadata )
    {
        foreach ( var (key, value) in metadata )
        {
            into[ key ] = value;
        }
    }
}
