using Andalus.Cryptography.Pkcs11;

namespace Andalus.Cryptography.BouncyHsm;

/// <summary />
public class BouncyHsmCryptoProviderOptions
{
    /// <summary>
    /// Endpoint of the BouncyHsm PKCS#11 TCP server, as <c>tcp://host:port</c>:
    /// the server's <c>BouncyHsmSetup:TcpEndpoint</c> setting. This is not the
    /// URL of the REST API / web UI (by default <c>http://localhost:5000/</c>).
    /// </summary>
    /// <remarks>
    /// <para>
    /// When <c>null</c>, the native library uses the <c>BOUNCY_HSM_CFG_STRING</c>
    /// environment variable if set, otherwise its default of <c>127.0.0.1:8765</c>.
    /// When the port is omitted, 8765 is used.
    /// </para>
    /// <para>
    /// The endpoint is passed to the native library by setting <c>Server</c> and
    /// <c>Port</c> in <c>BOUNCY_HSM_CFG_STRING</c> for the whole process; other
    /// settings in the variable (<c>LogTarget</c>, <c>LogLevel</c>, <c>Tag</c>)
    /// are kept. The library reads it when it is loaded, so all BouncyHsm
    /// providers alive in a process share the endpoint of the first one created.
    /// </para>
    /// </remarks>
    public Uri? Endpoint { get; init; }

    /// <summary>
    /// Slot ID of the token to use.
    /// </summary>
    public required int SlotId { get; init; }

    /// <summary>
    /// User PIN for the token.
    /// </summary>
    public required string UserPin { get; init; }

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
