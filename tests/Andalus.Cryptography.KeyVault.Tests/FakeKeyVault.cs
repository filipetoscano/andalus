using Azure;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using KvKeyType = Azure.Security.KeyVault.Keys.KeyType;
using KvSignResult = Azure.Security.KeyVault.Keys.Cryptography.SignResult;

namespace Andalus.Cryptography.KeyVault.Tests;

/// <summary>
/// In-memory Key Vault which does real cryptography: keys are .NET ECDSA/RSA
/// keys, and signatures are IEEE P1363 for EC, as Key Vault returns them.
/// Records every request, so tests can check what the provider sends.
/// </summary>
internal sealed class FakeKeyClient : KeyClient
{
    /// <summary />
    public static readonly Uri FakeVaultUri = new( "https://fake.vault.azure.net/" );

    private readonly Dictionary<string, List<FakeKey>> _keys = new();


    /// <summary />
    public List<CreateEcKeyOptions> EcRequests { get; } = new();

    /// <summary />
    public List<CreateRsaKeyOptions> RsaRequests { get; } = new();

    /// <summary />
    public List<ImportKeyOptions> ImportRequests { get; } = new();

    /// <summary />
    public List<string> Deleted { get; } = new();

    /// <summary>
    /// Clients created. The real one gets the key before it is first used.
    /// </summary>
    public int ClientsCreated { get; private set; }

    /// <summary>
    /// When set, delete operations never complete on their own.
    /// </summary>
    public bool HoldDeletion { get; set; }

    /// <summary>
    /// When set, imports store another P-256 key instead of the one sent.
    /// </summary>
    public bool ServeOtherKey { get; set; }


    /// <inheritdoc />
    public override Task<Response<KeyVaultKey>> CreateEcKeyAsync( CreateEcKeyOptions ecKeyOptions, CancellationToken cancellationToken = default )
    {
        EcRequests.Add( ecKeyOptions );

        var curve = ecKeyOptions.CurveName switch
        {
            var c when c == KeyCurveName.P256 => ECCurve.NamedCurves.nistP256,
            var c when c == KeyCurveName.P384 => ECCurve.NamedCurves.nistP384,
            var c when c == KeyCurveName.P521 => ECCurve.NamedCurves.nistP521,
            var c when c == KeyCurveName.P256K => ECCurve.CreateFromValue( "1.3.132.0.10" ),
            _ => throw new RequestFailedException( 400, $"Unsupported curve {ecKeyOptions.CurveName}." ),
        };

        return Add( ecKeyOptions.Name, FakeKey.FromEc( ECDsa.Create( curve ) ) );
    }


    /// <inheritdoc />
    public override Task<Response<KeyVaultKey>> CreateRsaKeyAsync( CreateRsaKeyOptions rsaKeyOptions, CancellationToken cancellationToken = default )
    {
        RsaRequests.Add( rsaKeyOptions );

        return Add( rsaKeyOptions.Name, FakeKey.FromRsa( RSA.Create( rsaKeyOptions.KeySize ?? 2048 ) ) );
    }


    /// <summary>
    /// Adds a Key Exchange Key: by default as Key Vault requires one, an
    /// RSA-HSM key whose only operation is import.
    /// </summary>
    public KeyVaultKey AddKeyExchangeKey(
        string name,
        KeyOperation[]? operations = null,
        bool hsm = true,
        bool enabled = true,
        DateTimeOffset? expiresOn = null )
    {
        var key = FakeKey.FromRsa( RSA.Create( 3072 ) );
        key.Operations = operations ?? [ KeyOperation.Import ];
        key.Hsm = hsm;
        key.Enabled = enabled;
        key.ExpiresOn = expiresOn;

        return Add( name, key ).Result.Value;
    }


    /// <inheritdoc />
    public override Task<Response<KeyVaultKey>> ImportKeyAsync( ImportKeyOptions importKeyOptions, CancellationToken cancellationToken = default )
    {
        ImportRequests.Add( importKeyOptions );

        if ( ServeOtherKey == true )
            return Add( importKeyOptions.Name, FakeKey.FromEc( ECDsa.Create( ECCurve.NamedCurves.nistP256 ) ) );

        var jwk = importKeyOptions.Key;

        if ( jwk.T != null )
            return Add( importKeyOptions.Name, Unwrap( importKeyOptions ) );

        var key = jwk.CurveName != null
            ? FakeKey.FromEc( jwk.ToECDsa( includePrivateParameters: true ) )
            : FakeKey.FromRsa( jwk.ToRSA( includePrivateParameters: true ) );

        return Add( importKeyOptions.Name, key );
    }


    /// <summary>
    /// Opens a BYOK transfer blob as the BYOK specification describes it:
    /// <c>CKM_RSA_AES_KEY_WRAP</c> with RSA-OAEP-SHA1 under the Key Exchange
    /// Key named by <c>header.kid</c>, over a PKCS#8 private key.
    /// </summary>
    private FakeKey Unwrap( ImportKeyOptions options )
    {
        var jwk = options.Key;
        var ec = jwk.KeyType == KvKeyType.EcHsm;

        if ( options.HardwareProtected != true || ( ec == false && jwk.KeyType != KvKeyType.RsaHsm ) || ( ec == true && jwk.CurveName == null ) )
            throw new RequestFailedException( 400, "A BYOK key must be imported as RSA-HSM or EC-HSM, with its curve." );

        using var blob = JsonDocument.Parse( jwk.T );
        var root = blob.RootElement;
        var header = root.GetProperty( "header" );

        if ( root.GetProperty( "schema_version" ).GetString() != "1.0.0"
            || header.GetProperty( "alg" ).GetString() != "dir"
            || header.GetProperty( "enc" ).GetString() != "CKM_RSA_AES_KEY_WRAP" )
            throw new RequestFailedException( 400, "Unsupported transfer blob." );

        var kid = new KeyVaultKeyIdentifier( new Uri( header.GetProperty( "kid" ).GetString()! ) );
        var kek = Find( kid.Name, kid.Version ?? "" );

        if ( kek == null || kid.Version == null || kek.Operations?.SequenceEqual( [ KeyOperation.Import ] ) != true )
            throw new RequestFailedException( 400, $"{kid.SourceId} is not a key exchange key." );

        var wrapped = Base64Url.DecodeFromChars( root.GetProperty( "ciphertext" ).GetString() );
        var size = kek.Rsa!.KeySize / 8;

        byte[] pkcs8;

        try
        {
            var aesKey = kek.Rsa.Decrypt( wrapped[ ..size ], RSAEncryptionPadding.OaepSHA1 );

            var engine = new AesWrapPadEngine();
            engine.Init( false, new KeyParameter( aesKey ) );
            pkcs8 = engine.Unwrap( wrapped, size, wrapped.Length - size );
        }
        catch ( Exception ex ) when ( ex is CryptographicException or InvalidCipherTextException )
        {
            throw new RequestFailedException( 400, "The key material cannot be unwrapped." );
        }

        FakeKey key;

        if ( ec == true )
        {
            var ecdsa = ECDsa.Create();
            ecdsa.ImportPkcs8PrivateKey( pkcs8, out _ );

            if ( new JsonWebKey( ecdsa ).CurveName != jwk.CurveName )
                throw new RequestFailedException( 400, "The key material is not on the declared curve." );

            key = FakeKey.FromEc( ecdsa );
        }
        else
        {
            var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey( pkcs8, out _ );
            key = FakeKey.FromRsa( rsa );
        }

        key.Hsm = true;

        return key;
    }


    /// <inheritdoc />
    public override Task<Response<KeyVaultKey>> GetKeyAsync( string name, string? version = null, CancellationToken cancellationToken = default )
    {
        var key = Find( name, version ) ?? throw NotFound( name );

        return Task.FromResult( Response.FromValue( key.ToKeyVaultKey(), null! ) );
    }


    /// <inheritdoc />
    public override Task<DeleteKeyOperation> StartDeleteKeyAsync( string name, CancellationToken cancellationToken = default )
    {
        if ( _keys.Remove( name ) == false )
            throw NotFound( name );

        Deleted.Add( name );

        return Task.FromResult<DeleteKeyOperation>( new FakeDeleteKeyOperation( name, HoldDeletion ) );
    }


    /// <inheritdoc />
    /// <remarks>
    /// As with the real client, an unknown key only fails when used.
    /// </remarks>
    public override CryptographyClient GetCryptographyClient( string keyName, string? keyVersion = null )
    {
        ClientsCreated++;

        return new FakeCryptographyClient( keyName, Find( keyName, keyVersion ) );
    }


    /// <summary />
    private Task<Response<KeyVaultKey>> Add( string name, FakeKey key )
    {
        key.Id = new Uri( FakeVaultUri, $"keys/{name}/{Guid.NewGuid():N}" );

        if ( _keys.TryGetValue( name, out var versions ) == false )
            _keys[ name ] = versions = new();

        versions.Add( key );

        return Task.FromResult( Response.FromValue( key.ToKeyVaultKey(), null! ) );
    }


    /// <summary />
    private FakeKey? Find( string name, string? version )
    {
        if ( _keys.TryGetValue( name, out var versions ) == false )
            return null;

        return string.IsNullOrEmpty( version ) == true
            ? versions[ ^1 ]
            : versions.FirstOrDefault( k => k.Id.Segments[ ^1 ] == version );
    }


    /// <summary />
    internal static RequestFailedException NotFound( string name ) => new( 404, $"A key with (name/id) {name} was not found in this key vault." );
}


/// <summary>
/// One version of a key, private half included.
/// </summary>
internal sealed class FakeKey
{
    /// <summary />
    public Uri Id { get; set; } = null!;

    /// <summary />
    public ECDsa? Ecdsa { get; private init; }

    /// <summary />
    public RSA? Rsa { get; private init; }

    /// <summary>Allowed operations; the key type's defaults when null.</summary>
    public IList<KeyOperation>? Operations { get; set; }

    /// <summary />
    public bool Hsm { get; set; }

    /// <summary />
    public bool Enabled { get; set; } = true;

    /// <summary />
    public DateTimeOffset? ExpiresOn { get; set; }


    /// <summary />
    public static FakeKey FromEc( ECDsa ecdsa ) => new() { Ecdsa = ecdsa };

    /// <summary />
    public static FakeKey FromRsa( RSA rsa ) => new() { Rsa = rsa };


    /// <summary>
    /// What Key Vault returns: the public half only.
    /// </summary>
    public KeyVaultKey ToKeyVaultKey()
    {
        var jwk = Ecdsa != null
            ? new JsonWebKey( Ecdsa, includePrivateParameters: false, Operations )
            : new JsonWebKey( Rsa!, includePrivateParameters: false, Operations );

        if ( Hsm == true )
            jwk.KeyType = Ecdsa != null ? KvKeyType.EcHsm : KvKeyType.RsaHsm;

        var segments = Id.Segments;
        var properties = KeyModelFactory.KeyProperties( Id, FakeKeyClient.FakeVaultUri, segments[ ^2 ].TrimEnd( '/' ), segments[ ^1 ] );
        properties.Enabled = Enabled;
        properties.ExpiresOn = ExpiresOn;

        return KeyModelFactory.KeyVaultKey( properties, jwk );
    }
}


/// <summary />
internal sealed class FakeCryptographyClient : CryptographyClient
{
    private readonly string _name;
    private readonly FakeKey? _key;


    /// <summary />
    public FakeCryptographyClient( string name, FakeKey? key )
    {
        _name = name;
        _key = key;
    }


    /// <inheritdoc />
    public override Task<KvSignResult> SignAsync( SignatureAlgorithm algorithm, byte[] digest, CancellationToken cancellationToken = default )
    {
        var key = _key ?? throw FakeKeyClient.NotFound( _name );
        var hash = CheckAlgorithm( key, algorithm, digest );

        var signature = key.Ecdsa != null
            ? key.Ecdsa.SignHash( digest )
            : key.Rsa!.SignHash( digest, hash, RSASignaturePadding.Pkcs1 );

        return Task.FromResult( CryptographyModelFactory.SignResult( key.Id.ToString(), signature, algorithm ) );
    }


    /// <inheritdoc />
    public override Task<VerifyResult> VerifyAsync( SignatureAlgorithm algorithm, byte[] digest, byte[] signature, CancellationToken cancellationToken = default )
    {
        var key = _key ?? throw FakeKeyClient.NotFound( _name );
        var hash = CheckAlgorithm( key, algorithm, digest );

        var valid = key.Ecdsa != null
            ? key.Ecdsa.VerifyHash( digest, signature )
            : key.Rsa!.VerifyHash( digest, signature, hash, RSASignaturePadding.Pkcs1 );

        return Task.FromResult( CryptographyModelFactory.VerifyResult( key.Id.ToString(), valid, algorithm ) );
    }


    /// <summary>
    /// Rejects what Key Vault rejects: an algorithm for another kind of key or
    /// curve (ES* pairs the curve with the hash), or a digest of the wrong size.
    /// </summary>
    private static HashAlgorithmName CheckAlgorithm( FakeKey key, SignatureAlgorithm algorithm, byte[] digest )
    {
        var (hash, size, curve) = algorithm.ToString() switch
        {
            "ES256" => (HashAlgorithmName.SHA256, 32, "1.2.840.10045.3.1.7"),
            "ES384" => (HashAlgorithmName.SHA384, 48, "1.3.132.0.34"),
            "ES512" => (HashAlgorithmName.SHA512, 64, "1.3.132.0.35"),
            "ES256K" => (HashAlgorithmName.SHA256, 32, "1.3.132.0.10"),
            "RS256" => (HashAlgorithmName.SHA256, 32, null),
            "RS384" => (HashAlgorithmName.SHA384, 48, null),
            "RS512" => (HashAlgorithmName.SHA512, 64, null),
            _ => throw new RequestFailedException( 400, $"Unsupported algorithm {algorithm}." ),
        };

        var keyCurve = key.Ecdsa?.ExportParameters( false ).Curve.Oid.Value;

        if ( keyCurve != curve || digest.Length != size )
            throw new RequestFailedException( 400, $"Algorithm {algorithm} is not valid for this key or digest." );

        return hash;
    }
}


/// <summary />
internal sealed class FakeDeleteKeyOperation : DeleteKeyOperation
{
    private readonly string _name;
    private readonly bool _hold;


    /// <summary />
    public FakeDeleteKeyOperation( string name, bool hold )
    {
        _name = name;
        _hold = hold;
    }


    /// <inheritdoc />
    public override async ValueTask<Response<DeletedKey>> WaitForCompletionAsync( CancellationToken cancellationToken = default )
    {
        if ( _hold == true )
            await Task.Delay( Timeout.Infinite, cancellationToken );

        var properties = KeyModelFactory.KeyProperties( new Uri( FakeKeyClient.FakeVaultUri, $"keys/{_name}" ), FakeKeyClient.FakeVaultUri, _name );

        return Response.FromValue( KeyModelFactory.DeletedKey( properties, null! ), null! );
    }
}
