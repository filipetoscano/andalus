namespace Andalus.Cryptography.Pkcs11;

/// <summary />
public sealed class Pkcs11CryptoProviderOptions
{
    /// <summary>
    /// Default for <see cref="MaxSessions" />.
    /// </summary>
    public const int DefaultMaxSessions = 16;

    /// <summary>
    /// Default for <see cref="SessionIdleTimeout" />.
    /// </summary>
    public static readonly TimeSpan DefaultSessionIdleTimeout = TimeSpan.FromMinutes( 5 );


    /// <summary>
    /// Path to the vendor's native PKCS#11 shared library.
    /// Examples:
    ///   Linux (Luna):     /usr/safenet/lunaclient/lib/libCryptoki2_64.so
    ///   Linux (SoftHSMv2): /usr/lib/softhsm/libsofthsm2.so
    ///   Linux (BouncyHsm): runtimes/linux-x64/native/BouncyHsm.Pkcs11Lib.so
    ///   Windows (Luna):   C:\Program Files\SafeNet\LunaClient\cryptoki.dll
    /// </summary>
    public required string LibraryPath { get; init; }

    /// <summary>
    /// Slot ID of the token to use.
    /// </summary>
    public required int SlotId { get; init; }

    /// <summary>
    /// User PIN for the token.
    /// </summary>
    public required string UserPin { get; init; }

    /// <summary>
    /// Token attribute which identifies keys. Defaults to <see cref="Pkcs11KeyIdentifier.CkaId" />.
    /// </summary>
    public Pkcs11KeyIdentifier KeyIdentifier { get; init; } = Pkcs11KeyIdentifier.CkaId;

    /// <summary>
    /// Whether operations which only read from the token (sign, verify, get the
    /// public key) open read/write sessions. Defaults to <c>false</c>: read-only.
    /// </summary>
    /// <remarks>
    /// For tokens which do not support read-only sessions, such as Thales CADP.
    /// </remarks>
    public bool ReadWriteSessions { get; init; }

    /// <summary>
    /// Most sessions in use at a time by sign, verify and get public key: when all
    /// are, operations wait for one. Sessions are kept open between operations, and
    /// reused. Creating or removing a key uses one more, for as long as it takes.
    /// </summary>
    /// <remarks>
    /// Must not be larger than what the token allows. Zero opens a session for each
    /// operation, and has no limit: it is for tokens on which reuse does not work.
    /// </remarks>
    public int MaxSessions { get; init; } = DefaultMaxSessions;

    /// <summary>
    /// How long a session is kept open, and so logged in to the token, without being
    /// used: 5 minutes by default. <see cref="Timeout.InfiniteTimeSpan" /> keeps them
    /// until the provider is disposed.
    /// </summary>
    public TimeSpan SessionIdleTimeout { get; init; } = DefaultSessionIdleTimeout;
}
