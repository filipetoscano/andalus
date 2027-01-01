using Andalus.Cryptography.Pkcs11;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Andalus.Cryptography.ThalesCadp;

/// <summary>
/// PKCS#11 crypto provider for Thales CipherTrust Application Data Protection
/// (CADP) for C, whose PKCS#11 library keeps keys in CipherTrust Manager.
/// </summary>
/// <remarks>
/// <para>
/// Keys are identified by their name on CipherTrust Manager:
/// <see cref="KeyReference.KeyId" /> is the <see cref="KeyCreationOptions.KeyName" />
/// given on creation, which must be unique.
/// </para>
/// <para>
/// Only RSA keys are supported: CADP's PKCS#11 API documents RSA key pairs and
/// signatures, but no EC mechanisms. Importing keys is not supported.
/// </para>
/// </remarks>
public class ThalesCadpCryptoProvider : Pkcs11CryptoProvider
{
    /// <summary>
    /// Environment variable which the library reads the path of its properties file from.
    /// </summary>
    internal const string PropertiesVariable = "NAE_Properties_Conf_Filename";

    /// <summary>
    /// Longest key name accepted by CipherTrust Manager.
    /// </summary>
    internal const int MaxKeyNameLength = 256;


    /// <summary />
    public ThalesCadpCryptoProvider( ThalesCadpCryptoProviderOptions options )
        : base( CreatePkcs11Options( options ) )
    {
    }


    /// <inheritdoc />
    public override Task<KeyReference> CreateKeyPairAsync(
        KeyCreationOptions options,
        CancellationToken cancellationToken = default )
    {
        EnsureSupported( options.KeyType );

        if ( options.KeyName.Length > MaxKeyNameLength )
            throw new ArgumentException( $"Key name is {options.KeyName.Length} characters long: CipherTrust Manager accepts at most {MaxKeyNameLength}.", nameof( options ) );

        return base.CreateKeyPairAsync( options, cancellationToken );
    }


    /// <inheritdoc />
    public override Task<byte[]> GetPublicKeyAsync(
        KeyReference key,
        CancellationToken cancellationToken = default )
    {
        EnsureSupported( key.KeyType );
        return base.GetPublicKeyAsync( key, cancellationToken );
    }


    /// <inheritdoc />
    public override Task<KeyReference> ImportKeyPairAsync(
        KeyCreationOptions options,
        KeyPair keyPair,
        CancellationToken cancellationToken = default )
    {
        throw new NotSupportedException( "Importing keys is not supported by the Thales CADP provider." );
    }


    /// <inheritdoc />
    public override Task<RemoveResult> RemoveKeyPairAsync(
        KeyReference key,
        CancellationToken cancellationToken = default )
    {
        EnsureSupported( key.KeyType );
        return base.RemoveKeyPairAsync( key, cancellationToken );
    }


    /// <inheritdoc />
    public override Task<SignResult> SignHashAsync(
        KeyReference key,
        ReadOnlyMemory<byte> hash,
        HashAlgorithmName hashAlgorithm,
        CancellationToken cancellationToken = default )
    {
        EnsureSupported( key.KeyType );
        return base.SignHashAsync( key, hash, hashAlgorithm, cancellationToken );
    }


    /// <inheritdoc />
    public override Task<bool> VerifyHashAsync(
        KeyReference key,
        ReadOnlyMemory<byte> hash,
        ReadOnlyMemory<byte> signature,
        HashAlgorithmName hashAlgorithm,
        CancellationToken cancellationToken = default )
    {
        EnsureSupported( key.KeyType );
        return base.VerifyHashAsync( key, hash, signature, hashAlgorithm, cancellationToken );
    }


    /// <summary>
    /// CADP supports RSA keys only.
    /// </summary>
    internal static void EnsureSupported( KeyType keyType )
    {
        if ( keyType.Family() != KeyFamily.Rsa )
            throw new NotSupportedException( $"'{keyType}' is not supported by the Thales CADP provider: only RSA keys are." );
    }


    /// <summary />
    private static Pkcs11CryptoProviderOptions CreatePkcs11Options( ThalesCadpCryptoProviderOptions options )
    {
        ArgumentNullException.ThrowIfNull( options );

        var userPin = BuildUserPin( options );
        var libraryPath = ResolveLibraryPath( options.LibraryPath );

        if ( options.PropertiesFile != null )
            Environment.SetEnvironmentVariable( PropertiesVariable, ResolvePropertiesFile( options.PropertiesFile ) );

        return new Pkcs11CryptoProviderOptions
        {
            LibraryPath = libraryPath,
            SlotId = options.SlotId,
            UserPin = userPin,
            MaxSessions = options.MaxSessions,
            SessionIdleTimeout = options.SessionIdleTimeout,

            // CADP cannot search by, nor set, CKA_ID; and has no read-only sessions
            KeyIdentifier = Pkcs11KeyIdentifier.Label,
            ReadWriteSessions = true,
        };
    }


    /// <summary>
    /// PIN for C_Login: <c>[ConnectorPin:][Domain||]Username:Password</c>.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// A field is missing, or contains a separator which would make the PIN ambiguous.
    /// </exception>
    internal static string BuildUserPin( ThalesCadpCryptoProviderOptions options )
    {
        if ( string.IsNullOrEmpty( options.Username ) == true )
            throw new ArgumentException( "Username is required.", nameof( options ) );

        if ( string.IsNullOrEmpty( options.Password ) == true )
            throw new ArgumentException( "Password is required.", nameof( options ) );

        // The password comes last, so it may contain any character
        EnsureNoSeparator( options.Username, nameof( options.Username ) );

        if ( options.Domain != null )
        {
            if ( options.Domain.Length == 0 )
                throw new ArgumentException( "Domain, when set, must not be empty.", nameof( options ) );

            EnsureNoSeparator( options.Domain, nameof( options.Domain ) );
        }

        if ( options.ConnectorPin != null )
        {
            if ( options.ConnectorPin.Length == 0 )
                throw new ArgumentException( "ConnectorPin, when set, must not be empty.", nameof( options ) );

            EnsureNoSeparator( options.ConnectorPin, nameof( options.ConnectorPin ) );
        }

        var user = options.Domain != null ? $"{options.Domain}||{options.Username}" : options.Username;
        var pin = $"{user}:{options.Password}";

        return options.ConnectorPin != null ? $"{options.ConnectorPin}:{pin}" : pin;
    }


    /// <summary />
    private static void EnsureNoSeparator( string value, string name )
    {
        if ( value.Contains( ':' ) == true || value.Contains( "||", StringComparison.Ordinal ) == true )
            throw new ArgumentException( $"{name} must not contain ':' or '||', which separate the fields of the CADP login.", "options" );
    }


    /// <summary>
    /// The library at <paramref name="path" />, or at the default installation path.
    /// </summary>
    /// <exception cref="FileNotFoundException">The library does not exist.</exception>
    /// <exception cref="PlatformNotSupportedException">
    /// No path is given, and CADP has no default installation path on this platform.
    /// </exception>
    internal static string ResolveLibraryPath( string? path )
    {
        path ??= DefaultLibraryPath()
            ?? throw new PlatformNotSupportedException( $"CADP for C has no default installation path on '{RuntimeInformation.RuntimeIdentifier}': set LibraryPath." );

        var fullPath = Path.GetFullPath( path );

        if ( File.Exists( fullPath ) == false )
            throw new FileNotFoundException( $"CADP for C PKCS#11 library not found at '{fullPath}'. Install CADP for C, or set LibraryPath.", fullPath );

        return fullPath;
    }


    /// <summary>
    /// Default installation path of the library on this platform, if any.
    /// </summary>
    internal static string? DefaultLibraryPath()
    {
        if ( OperatingSystem.IsWindows() == true )
            return Path.Combine( Environment.GetFolderPath( Environment.SpecialFolder.ProgramFiles ), "CipherTrust", "CADP_for_C", "libcadp_pkcs11.dll" );

        if ( OperatingSystem.IsLinux() == true )
            return "/opt/CipherTrust/CADP_for_C/libcadp_pkcs11.so";

        return null;
    }


    /// <summary />
    /// <exception cref="FileNotFoundException">The properties file does not exist.</exception>
    internal static string ResolvePropertiesFile( string path )
    {
        var fullPath = Path.GetFullPath( path );

        if ( File.Exists( fullPath ) == false )
            throw new FileNotFoundException( $"CADP properties file not found at '{fullPath}'.", fullPath );

        return fullPath;
    }
}
