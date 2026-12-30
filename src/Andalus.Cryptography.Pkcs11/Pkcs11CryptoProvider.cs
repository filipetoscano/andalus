using Andalus.Cryptography.Internal;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Andalus.Cryptography.Pkcs11;

/// <summary />
/// <remarks>
/// <para>
/// Each operation runs in its own session, so a provider can be used from several
/// threads at once. The native library is loaded once per process and shared by
/// all providers which use it; it is finalized when the last one is disposed.
/// </para>
/// <para>
/// PKCS#11 keeps the login state per application, not per session: while any
/// session of the process is logged in to the token, every session is. A
/// provider therefore treats <c>CKR_USER_ALREADY_LOGGED_IN</c> as success, which
/// also means that a provider configured with a wrong PIN can operate while
/// another provider in the same process is logged in to the same token.
/// </para>
/// </remarks>
public class Pkcs11CryptoProvider : ICryptoProvider, IDisposable
{
    private static readonly Pkcs11InteropFactories _factories = new();

    /// <summary>
    /// Loaded libraries by full path. Guarded by <see cref="_librariesLock" />, so
    /// that loading, reference counting and finalizing cannot interleave.
    /// </summary>
    private static readonly Dictionary<string, SharedPkcs11Library> _libraries = new();
    private static readonly object _librariesLock = new();

    private readonly Pkcs11CryptoProviderOptions _options;
    private readonly string _libraryPath;
    private readonly IPkcs11Library _pkcs11;
    private readonly ISlot _slot;
    private readonly SessionType _readSessionType;
    private int _disposed;


    /// <summary />
    public Pkcs11CryptoProvider( Pkcs11CryptoProviderOptions options )
    {
        _options = options;
        _readSessionType = options.ReadWriteSessions == true ? SessionType.ReadWrite : SessionType.ReadOnly;
        _libraryPath = Path.GetFullPath( options.LibraryPath );
        _pkcs11 = AcquireLibrary( _libraryPath );

        try
        {
            _slot = _pkcs11
                .GetSlotList( SlotsType.WithTokenPresent )
                .FirstOrDefault( s => s.GetSlotInfo().SlotId == (ulong) options.SlotId )
                ?? throw new CryptographicException( $"Slot {options.SlotId} not found." );
        }
        catch
        {
            // Dispose will never run: release the reference taken above
            ReleaseLibrary( _libraryPath );
            throw;
        }
    }


    /// <inheritdoc />
    public virtual Task<KeyReference> CreateKeyPairAsync(
        KeyCreationOptions options,
        CancellationToken cancellationToken = default )
    {
        Enter( cancellationToken );

        // The hash is wrapped in a DigestInfo on each signature: only check that it is supported
        _ = options.ResolveHashAlgorithm();

        var byLabel = _options.KeyIdentifier == Pkcs11KeyIdentifier.Label;

        if ( byLabel == true )
            _ = ParseLabel( options.KeyName );

        using var session = OpenUserSession( SessionType.ReadWrite );

        // The label is the key id: a second key with the same label would make it ambiguous
        if ( byLabel == true
            && ( FindKeys( session, CKO.CKO_PRIVATE_KEY, options.KeyName ).Count > 0
              || FindKeys( session, CKO.CKO_PUBLIC_KEY, options.KeyName ).Count > 0 ) )
            throw new CryptographicException( $"A key labelled '{options.KeyName}' already exists: key names must be unique." );

        var ckaId = byLabel == true ? null : Guid.NewGuid().ToByteArray();

        var (publicHandle, privateHandle) = options.KeyType.Family() == KeyFamily.Ecdsa
            ? GenerateEcKeyPair( session, options, ckaId )
            : GenerateRsaKeyPair( session, options, ckaId );

        var keyId = byLabel == true
            ? options.KeyName
            : ReadCkaId( session, privateHandle );

        return Task.FromResult( new KeyReference
        {
            KeyId = keyId,
            KeyType = options.KeyType,
        } );
    }


    /// <inheritdoc />
    public virtual Task<byte[]> GetPublicKeyAsync(
        KeyReference key,
        CancellationToken cancellationToken = default )
    {
        Enter( cancellationToken );

        using var session = OpenUserSession( _readSessionType );

        var handle = FindKey( session, CKO.CKO_PUBLIC_KEY, key.KeyId );

        // Try CKA_PUBLIC_KEY_INFO first (PKCS#11 v2.40+)
        try
        {
            var attrs = session.GetAttributeValue( handle,
                new List<CKA> { CKA.CKA_PUBLIC_KEY_INFO } );

            var value = attrs[ 0 ].GetValueAsByteArray();

            if ( value is { Length: > 0 } )
                return Task.FromResult( value );
        }
        catch ( Pkcs11Exception )
        {
            // Not supported by this token, fall through
        }

        // Reconstruct SubjectPublicKeyInfo from raw attributes
        byte[] spki;

        if ( key.KeyType.Family() == KeyFamily.Ecdsa )
        {
            var attrs = session.GetAttributeValue( handle, new List<CKA> { CKA.CKA_EC_PARAMS, CKA.CKA_EC_POINT } );
            spki = BuildEcSubjectPublicKeyInfo( attrs[ 0 ].GetValueAsByteArray(), attrs[ 1 ].GetValueAsByteArray() );
        }
        else
        {
            var attrs = session.GetAttributeValue( handle, new List<CKA> { CKA.CKA_MODULUS, CKA.CKA_PUBLIC_EXPONENT } );
            spki = BuildRsaSubjectPublicKeyInfo( attrs[ 0 ].GetValueAsByteArray(), attrs[ 1 ].GetValueAsByteArray() );
        }

        return Task.FromResult( spki );
    }


    /// <inheritdoc />
    public virtual Task<KeyReference> ImportKeyPairAsync(
        KeyCreationOptions options,
        KeyPair keyPair,
        CancellationToken cancellationToken = default )
    {
        throw new NotImplementedException();
    }


    /// <inheritdoc />
    public virtual Task<RemoveResult> RemoveKeyPairAsync(
        KeyReference key,
        CancellationToken cancellationToken = default )
    {
        Enter( cancellationToken );

        using var session = OpenUserSession( SessionType.ReadWrite );

        // Find both halves before destroying either, and remove whichever exist:
        // a key whose public half is already gone must still be removable
        var handles = FindKeys( session, CKO.CKO_PRIVATE_KEY, key.KeyId )
            .Concat( FindKeys( session, CKO.CKO_PUBLIC_KEY, key.KeyId ) )
            .ToList();

        if ( handles.Count == 0 )
            throw new CryptographicException( $"No key {Describe( key.KeyId )} found." );

        for ( var i = 0; i < handles.Count; i++ )
        {
            try
            {
                session.DestroyObject( handles[ i ] );
            }
            catch ( Pkcs11Exception ex ) when ( i > 0 && ex.RV is CKR.CKR_OBJECT_HANDLE_INVALID or CKR.CKR_KEY_HANDLE_INVALID )
            {
                // Some tokens (Thales CADP) delete the whole key pair when either half is destroyed
            }
        }

        return Task.FromResult( new RemoveResult
        {
            CompleteAsync = Task.CompletedTask,
        } );
    }


    /// <inheritdoc />
    public virtual Task<SignResult> SignHashAsync(
        KeyReference key,
        ReadOnlyMemory<byte> hash,
        HashAlgorithmName hashAlgorithm,
        CancellationToken cancellationToken = default )
    {
        Enter( cancellationToken );

        using var session = OpenUserSession( _readSessionType );

        var handle = FindKey( session, CKO.CKO_PRIVATE_KEY, key.KeyId );
        var ckm = MapSignMechanism( key.KeyType );

        using var mechanism = _factories.MechanismFactory.Create( ckm );
        var raw = session.Sign( mechanism, handle, ToSignInput( key.KeyType, hash, hashAlgorithm ) );

        // CKM_ECDSA returns IEEE P1363; normalize to DER
        byte[] signature = key.KeyType.Family() == KeyFamily.Ecdsa
            ? SignatureFormat.ConvertIeeeP1363ToDer( raw, key.KeyType.CurveOrder() )
            : raw;

        return Task.FromResult( new SignResult
        {
            KeyVersion = key.KeyId,
            Signature = signature,
        } );
    }


    /// <inheritdoc />
    public virtual Task<bool> VerifyHashAsync(
        KeyReference key,
        ReadOnlyMemory<byte> hash,
        ReadOnlyMemory<byte> signature,
        HashAlgorithmName hashAlgorithm,
        CancellationToken cancellationToken = default )
    {
        Enter( cancellationToken );

        // CKM_ECDSA expects IEEE P1363; input is DER. A signature which is not
        // valid DER is simply not a valid signature.
        byte[] signBytes;

        try
        {
            signBytes = key.KeyType.Family() == KeyFamily.Ecdsa
                ? SignatureFormat.ConvertDerToIeeeP1363( signature.ToArray(), key.KeyType.CurveOrder() )
                : signature.ToArray();
        }
        catch ( ArgumentException )
        {
            return Task.FromResult( false );
        }

        using var session = OpenUserSession( _readSessionType );

        var handle = FindKey( session, CKO.CKO_PUBLIC_KEY, key.KeyId );
        var ckm = MapSignMechanism( key.KeyType );

        using var mechanism = _factories.MechanismFactory.Create( ckm );

        try
        {
            session.Verify( mechanism, handle, ToSignInput( key.KeyType, hash, hashAlgorithm ), signBytes, out bool isValid );
            return Task.FromResult( isValid );
        }
        catch ( Pkcs11Exception ex ) when ( ex.RV == CKR.CKR_SIGNATURE_LEN_RANGE )
        {
            return Task.FromResult( false );
        }
    }


    /*
     * Session management
     */


    /// <summary />
    private ISession OpenUserSession( SessionType type )
    {
        var session = _slot.OpenSession( type );

        try
        {
            session.Login( CKU.CKU_USER, _options.UserPin );
        }
        catch ( Pkcs11Exception ex ) when ( ex.RV == CKR.CKR_USER_ALREADY_LOGGED_IN )
        {
            // Login state is per application: another session is logged in (see remarks)
        }
        catch
        {
            // A session left open keeps the token's login state alive, and every
            // later login on the slot then fails with CKR_USER_ALREADY_LOGGED_IN
            session.Dispose();
            throw;
        }

        return session;
    }


    /// <summary />
    public void Dispose()
    {
        // Idempotent: releasing twice would finalize the library under other providers
        if ( Interlocked.Exchange( ref _disposed, 1 ) == 1 )
            return;

        ReleaseLibrary( _libraryPath );
        GC.SuppressFinalize( this );
    }


    /// <summary />
    private void Enter( CancellationToken cancellationToken )
    {
        ObjectDisposedException.ThrowIf( Volatile.Read( ref _disposed ) == 1, this );
        cancellationToken.ThrowIfCancellationRequested();
    }


    /// <summary />
    private static IPkcs11Library AcquireLibrary( string path )
    {
        lock ( _librariesLock )
        {
            if ( _libraries.TryGetValue( path, out var shared ) == false )
            {
                shared = new SharedPkcs11Library( path, _factories );
                _libraries.Add( path, shared );
            }

            shared.AddRef();
            return shared.Library;
        }
    }


    /// <summary />
    private static void ReleaseLibrary( string path )
    {
        lock ( _librariesLock )
        {
            if ( _libraries.TryGetValue( path, out var shared ) == true && shared.Release() == 0 )
            {
                _libraries.Remove( path );
                shared.Library.Dispose(); // calls C_Finalize
            }
        }
    }


    /// <summary>
    /// Number of live providers using the library at <paramref name="path" />.
    /// </summary>
    internal static int LibraryReferences( string path )
    {
        lock ( _librariesLock )
            return _libraries.TryGetValue( Path.GetFullPath( path ), out var shared ) ? shared.References : 0;
    }


    /// <summary />
    internal string LibraryPath => _libraryPath;


    /*
     * Key generation
     */


    /// <summary />
    private static (IObjectHandle pub, IObjectHandle prv) GenerateEcKeyPair(
        ISession session,
        KeyCreationOptions options,
        byte[]? ckaId )
    {
        var ecParams = MapEcParams( options.KeyType );

        var pubTemplate = new List<IObjectAttribute>
        {
            _factories.ObjectAttributeFactory.Create( CKA.CKA_TOKEN, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_VERIFY, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_LABEL, options.KeyName ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_EC_PARAMS, ecParams ),
        };

        var prvTemplate = new List<IObjectAttribute>
        {
            _factories.ObjectAttributeFactory.Create( CKA.CKA_TOKEN, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_PRIVATE, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_SENSITIVE, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_EXTRACTABLE, options.Exportable ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_SIGN, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_LABEL, options.KeyName ),
        };

        AddCkaId( pubTemplate, prvTemplate, ckaId );

        using var mech = _factories.MechanismFactory.Create( CKM.CKM_EC_KEY_PAIR_GEN );
        session.GenerateKeyPair( mech, pubTemplate, prvTemplate,
            out var pubHandle, out var prvHandle );

        return (pubHandle, prvHandle);
    }


    /// <summary />
    private static (IObjectHandle pub, IObjectHandle prv) GenerateRsaKeyPair(
        ISession session,
        KeyCreationOptions options,
        byte[]? ckaId )
    {
        var keySize = options.KeyType switch
        {
            KeyType.Rsa2048 => 2048,
            KeyType.Rsa3072 => 3072,
            KeyType.Rsa4096 => 4096,
            _ => throw new NotSupportedException( $"'{options.KeyType}' is not an RSA key." ),
        };

        var pubTemplate = new List<IObjectAttribute>
        {
            _factories.ObjectAttributeFactory.Create( CKA.CKA_TOKEN, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_VERIFY, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_LABEL, options.KeyName ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_MODULUS_BITS, (ulong)keySize ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_PUBLIC_EXPONENT,
                new byte[] { 0x01, 0x00, 0x01 } ),
        };

        var prvTemplate = new List<IObjectAttribute>
        {
            _factories.ObjectAttributeFactory.Create( CKA.CKA_TOKEN, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_PRIVATE, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_SENSITIVE, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_EXTRACTABLE, options.Exportable ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_SIGN, true ),
            _factories.ObjectAttributeFactory.Create( CKA.CKA_LABEL, options.KeyName ),
        };

        AddCkaId( pubTemplate, prvTemplate, ckaId );

        using var mech = _factories.MechanismFactory.Create( CKM.CKM_RSA_PKCS_KEY_PAIR_GEN );
        session.GenerateKeyPair( mech, pubTemplate, prvTemplate,
            out var pubHandle, out var prvHandle );

        return (pubHandle, prvHandle);
    }


    /// <summary>
    /// Sets the same CKA_ID on both halves, unless keys are identified by label.
    /// </summary>
    private static void AddCkaId( List<IObjectAttribute> pubTemplate, List<IObjectAttribute> prvTemplate, byte[]? ckaId )
    {
        if ( ckaId == null )
            return;

        pubTemplate.Add( _factories.ObjectAttributeFactory.Create( CKA.CKA_ID, ckaId ) );
        prvTemplate.Add( _factories.ObjectAttributeFactory.Create( CKA.CKA_ID, ckaId ) );
    }


    /*
     * Object lookup
     */

    /// <summary />
    private IObjectHandle FindKey( ISession session, CKO objectClass, string keyId )
    {
        var handles = FindKeys( session, objectClass, keyId );

        return handles.Count switch
        {
            1 => handles[ 0 ],
            0 => throw new CryptographicException( $"{objectClass} {Describe( keyId )} not found." ),
            _ => throw new CryptographicException( $"Found more than one {objectClass} {Describe( keyId )} ({handles.Count}): the key id is ambiguous." ),
        };
    }


    /// <summary />
    private List<IObjectHandle> FindKeys( ISession session, CKO objectClass, string keyId )
    {
        var identifier = _options.KeyIdentifier == Pkcs11KeyIdentifier.Label
            ? _factories.ObjectAttributeFactory.Create( CKA.CKA_LABEL, ParseLabel( keyId ) )
            : _factories.ObjectAttributeFactory.Create( CKA.CKA_ID, ParseKeyId( keyId ) );

        var template = new List<IObjectAttribute>
        {
            _factories.ObjectAttributeFactory.Create( CKA.CKA_CLASS, objectClass ),
            identifier,
        };

        return session.FindAllObjects( template );
    }


    /// <summary>
    /// The key, as named in messages.
    /// </summary>
    private string Describe( string keyId ) => _options.KeyIdentifier == Pkcs11KeyIdentifier.Label
        ? $"labelled '{keyId}'"
        : $"with CKA_ID '{keyId}'";


    /// <summary>
    /// Key ids are the key's CKA_LABEL, when keys are identified by label.
    /// </summary>
    internal static string ParseLabel( string keyId )
    {
        if ( string.IsNullOrEmpty( keyId ) == true )
            throw new ArgumentException( "Key id must be a non-empty key label.", nameof( keyId ) );

        return keyId;
    }


    /// <summary>
    /// Key ids are the key's CKA_ID, hex-encoded.
    /// </summary>
    internal static byte[] ParseKeyId( string keyId )
    {
        if ( string.IsNullOrEmpty( keyId ) == true || keyId.Length % 2 != 0 || keyId.All( Uri.IsHexDigit ) == false )
            throw new ArgumentException( $"Key id '{keyId}' is not a hex-encoded CKA_ID.", nameof( keyId ) );

        return Convert.FromHexString( keyId );
    }


    /// <summary />
    private static string ReadCkaId( ISession session, IObjectHandle handle )
    {
        var attrs = session.GetAttributeValue( handle, new List<CKA> { CKA.CKA_ID } );
        return Convert.ToHexString( attrs[ 0 ].GetValueAsByteArray() );
    }


    /*
     * PKCS#11 mapping
     */

    /// <summary>
    /// DER-encoded OID for the EC curve, set as CKA_EC_PARAMS.
    /// </summary>
    internal static byte[] MapEcParams( KeyType keyType ) => keyType switch
    {
        KeyType.EcdsaP256 => [ 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 ],
        KeyType.EcdsaP384 => [ 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22 ],
        KeyType.EcdsaP521 => [ 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23 ],
        KeyType.EcdsaSecp256k1 => [ 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A ],
        _ => throw new NotSupportedException( $"'{keyType}' is not an EC key." )
    };


    /// <summary>
    /// CKM_ECDSA: signs a raw hash, no internal hashing.
    /// CKM_RSA_PKCS: PKCS#1 v1.5 padding of the raw input, which must already be
    /// a DER DigestInfo (see <see cref="ToSignInput" />).
    /// </summary>
    private static CKM MapSignMechanism( KeyType keyType ) => keyType.Family() switch
    {
        KeyFamily.Ecdsa => CKM.CKM_ECDSA,
        KeyFamily.Rsa => CKM.CKM_RSA_PKCS,
        _ => throw new NotSupportedException( $"'{keyType}' is not supported." )
    };



    /// <summary>
    /// Input for the sign/verify mechanism: CKM_RSA_PKCS does not add the
    /// DigestInfo, so for RSA the hash is wrapped with its algorithm identifier.
    /// This is what lets the caller choose any hash for an RSA key.
    /// </summary>
    private static byte[] ToSignInput( KeyType keyType, ReadOnlyMemory<byte> hash, HashAlgorithmName hashAlgorithm )
    {
        if ( keyType.Family() == KeyFamily.Rsa )
            return DigestInfo.Encode( hashAlgorithm, hash.Span );

        return hash.ToArray();
    }


    /// <summary>
    /// SubjectPublicKeyInfo from CKA_MODULUS and CKA_PUBLIC_EXPONENT.
    /// </summary>
    internal static byte[] BuildRsaSubjectPublicKeyInfo( byte[] modulus, byte[] exponent )
    {
        using var rsa = RSA.Create();

        rsa.ImportParameters( new RSAParameters
        {
            Modulus = modulus,
            Exponent = exponent,
        } );

        return rsa.ExportSubjectPublicKeyInfo();
    }


    /// <summary>
    /// SubjectPublicKeyInfo from CKA_EC_PARAMS and CKA_EC_POINT.
    /// </summary>
    internal static byte[] BuildEcSubjectPublicKeyInfo( byte[] ecParams, byte[] ecPoint )
    {
        // Determine the curve from the DER-encoded OID
        var (curve, fieldSize) = MapOidToCurve( ecParams );
        var point = DecodeEcPoint( ecPoint, fieldSize );

        var ecParameters = new ECParameters
        {
            Curve = curve,
            Q = new ECPoint
            {
                X = point[ 1..( fieldSize + 1 ) ],
                Y = point[ ( fieldSize + 1 ).. ],
            },
        };

        using var ecdsa = ECDsa.Create( ecParameters );
        return ecdsa.ExportSubjectPublicKeyInfo();
    }


    /// <summary>
    /// Uncompressed point <c>04 || x || y</c> from CKA_EC_POINT.
    /// </summary>
    /// <remarks>
    /// PKCS#11 specifies a DER OCTET STRING wrapping the point, but some tokens
    /// return the raw point. The two are told apart by length, which is exact:
    /// a raw point is <c>1 + 2 * fieldSize</c> bytes, and a wrapped one is longer
    /// by its DER header. (Looking at the first bytes is not enough: a raw point
    /// also starts with 0x04, and its next byte can look like a DER length.)
    /// </remarks>
    internal static byte[] DecodeEcPoint( byte[] data, int fieldSize )
    {
        var pointLength = 1 + 2 * fieldSize;
        byte[] point;

        if ( data.Length == pointLength )
        {
            point = data;
        }
        else
        {
            try
            {
                var reader = new AsnReader( data, AsnEncodingRules.DER );
                point = reader.ReadOctetString();
                reader.ThrowIfNotEmpty();
            }
            catch ( AsnContentException ex )
            {
                throw new CryptographicException( "CKA_EC_POINT is neither a raw nor a DER-wrapped EC point.", ex );
            }
        }

        if ( point.Length != pointLength || point[ 0 ] != 0x04 )
            throw new CryptographicException( "CKA_EC_POINT is not an uncompressed point for the key's curve." );

        return point;
    }


    /// <summary>
    /// Curve and field size in bytes, from the DER-encoded OID in CKA_EC_PARAMS.
    /// </summary>
    internal static (ECCurve Curve, int FieldSize) MapOidToCurve( byte[] derEncodedOid )
    {
        ReadOnlySpan<byte> oid = derEncodedOid;

        if ( oid.SequenceEqual( MapEcParams( KeyType.EcdsaP256 ) ) )
            return (ECCurve.NamedCurves.nistP256, 32);

        if ( oid.SequenceEqual( MapEcParams( KeyType.EcdsaP384 ) ) )
            return (ECCurve.NamedCurves.nistP384, 48);

        if ( oid.SequenceEqual( MapEcParams( KeyType.EcdsaP521 ) ) )
            return (ECCurve.NamedCurves.nistP521, 66);

        if ( oid.SequenceEqual( MapEcParams( KeyType.EcdsaSecp256k1 ) ) )
            return (ECCurve.CreateFromValue( "1.3.132.0.10" ), 32);

        throw new NotSupportedException(
            $"Unknown EC curve OID: {Convert.ToHexString( derEncodedOid )}" );
    }
}
