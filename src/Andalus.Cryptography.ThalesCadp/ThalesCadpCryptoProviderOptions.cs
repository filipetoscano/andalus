using Andalus.Cryptography.Pkcs11;

namespace Andalus.Cryptography.ThalesCadp;

/// <summary />
public sealed class ThalesCadpCryptoProviderOptions
{
    /// <summary>
    /// Path to the CADP for C PKCS#11 library. When <c>null</c>, the default
    /// installation path: <c>C:\Program Files\CipherTrust\CADP_for_C\libcadp_pkcs11.dll</c>
    /// on Windows, <c>/opt/CipherTrust/CADP_for_C/libcadp_pkcs11.so</c> on Linux.
    /// </summary>
    public string? LibraryPath { get; init; }

    /// <summary>
    /// Path to the <c>CADP_PKCS11.properties</c> configuration file. When
    /// <c>null</c>, the library looks for it in its default location: the
    /// <c>NAE_Properties_Conf_Filename</c> environment variable, the CADP
    /// installation folder, or the folder of the library.
    /// </summary>
    /// <remarks>
    /// The path is passed to the library by setting <c>NAE_Properties_Conf_Filename</c>
    /// for the whole process. The library reads it when it is loaded, so all
    /// providers alive in a process share the configuration of the first one
    /// created.
    /// </remarks>
    public string? PropertiesFile { get; init; }

    /// <summary>
    /// Slot ID. Defaults to 0.
    /// </summary>
    public int SlotId { get; init; }

    /// <summary>
    /// CipherTrust Manager user.
    /// </summary>
    public required string Username { get; init; }

    /// <summary>
    /// Password of the CipherTrust Manager user.
    /// </summary>
    public required string Password { get; init; }

    /// <summary>
    /// CipherTrust Manager domain, to use the keys of a domain other than the
    /// user's own. When <c>null</c>, the user's domain.
    /// </summary>
    public string? Domain { get; init; }

    /// <summary>
    /// PIN entered when the connector was registered, which CADP requires in
    /// LegacyVAE compatibility mode (<c>Client_Compatibility_Mode</c> in the
    /// properties file). Leave <c>null</c> in CipherTrust mode, the default.
    /// </summary>
    public string? ConnectorPin { get; init; }

    /// <summary>
    /// Most sessions in use at a time by sign, verify and get public key: when all
    /// are, operations wait for one. Sessions are kept open between operations, and
    /// reused. Creating or removing a key uses one more, for as long as it takes.
    /// </summary>
    /// <remarks>
    /// Must not be larger than what the token allows. Zero opens a session for each
    /// operation, and has no limit: it is for tokens on which reuse does not work.
    /// </remarks>
    public int MaxSessions { get; init; } = Pkcs11CryptoProviderOptions.DefaultMaxSessions;

    /// <summary>
    /// How long a session is kept open, and so logged in to the token, without being
    /// used: 5 minutes by default. <see cref="Timeout.InfiniteTimeSpan" /> keeps them
    /// until the provider is disposed.
    /// </summary>
    public TimeSpan SessionIdleTimeout { get; init; } = Pkcs11CryptoProviderOptions.DefaultSessionIdleTimeout;
}
