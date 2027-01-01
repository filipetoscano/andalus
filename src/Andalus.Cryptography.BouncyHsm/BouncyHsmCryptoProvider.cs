using Andalus.Cryptography.Pkcs11;
using System.Runtime.InteropServices;

namespace Andalus.Cryptography.BouncyHsm;

/// <summary>
/// PKCS#11 crypto provider pre-configured to use the native library
/// bundled inside the <c>BouncyHsm.Client</c> NuGet package.
/// Intended for development and integration testing only.
/// </summary>
public class BouncyHsmCryptoProvider : Pkcs11CryptoProvider
{
    /// <summary>
    /// Environment variable which the native library reads its settings from.
    /// </summary>
    internal const string ConfigVariable = "BOUNCY_HSM_CFG_STRING";

    /// <summary>
    /// Default port of the BouncyHsm PKCS#11 TCP server.
    /// </summary>
    internal const int DefaultPort = 8765;

    /// <summary />
    public BouncyHsmCryptoProvider( BouncyHsmCryptoProviderOptions options )
        : base( CreatePkcs11Options( options ) )
    {
    }


    /// <summary />
    private static Pkcs11CryptoProviderOptions CreatePkcs11Options( BouncyHsmCryptoProviderOptions options )
    {
        if ( options.Endpoint != null )
        {
            var existing = Environment.GetEnvironmentVariable( ConfigVariable );
            Environment.SetEnvironmentVariable( ConfigVariable, BuildConfigString( options.Endpoint, existing ) );
        }

        return new Pkcs11CryptoProviderOptions
        {
            LibraryPath = ResolvePkcs11LibraryPath(),
            SlotId = options.SlotId,
            UserPin = options.UserPin,
            MaxSessions = options.MaxSessions,
            SessionIdleTimeout = options.SessionIdleTimeout,
        };
    }


    /// <summary>
    /// Builds the native library's configuration string for the endpoint,
    /// keeping any other settings from <paramref name="existing" />.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The endpoint is not a <c>tcp://</c> URI, such as the REST API URL.
    /// </exception>
    internal static string BuildConfigString( Uri endpoint, string? existing )
    {
        if ( endpoint.IsAbsoluteUri == false || endpoint.Scheme != "tcp" )
        {
            var hint = endpoint.IsAbsoluteUri == true && ( endpoint.Scheme == Uri.UriSchemeHttp || endpoint.Scheme == Uri.UriSchemeHttps )
                ? " This looks like the REST API / web UI URL: the PKCS#11 library connects to the TCP endpoint instead."
                : "";

            throw new ArgumentException(
                $"BouncyHsm endpoint '{endpoint}' must be the PKCS#11 TCP endpoint, as tcp://host:port " +
                $"(server setting BouncyHsmSetup:TcpEndpoint, default tcp://127.0.0.1:{DefaultPort}).{hint}",
                nameof( endpoint ) );
        }

        var port = endpoint.Port > 0 ? endpoint.Port : DefaultPort;
        var parts = new List<string> { $"Server={endpoint.DnsSafeHost}", $"Port={port}" };

        foreach ( var part in ( existing ?? "" ).Split( ';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries ) )
        {
            var key = part.Split( '=', 2 )[ 0 ].Trim();

            if ( key.Equals( "Server", StringComparison.OrdinalIgnoreCase ) == false
                && key.Equals( "Port", StringComparison.OrdinalIgnoreCase ) == false )
                parts.Add( part );
        }

        return string.Join( "; ", parts ) + ";";
    }


    /// <summary>
    /// Resolves the path to the native PKCS#11 library bundled in
    /// the BouncyHsm.Client NuGet package, based on the current
    /// runtime platform.
    /// </summary>
    private static string ResolvePkcs11LibraryPath()
    {
        var baseDir = AppContext.BaseDirectory;

        var (rid, fileName) = GetPlatformInfo();

        var path = Path.Combine( baseDir, "runtimes", rid, "native", fileName );

        if ( File.Exists( path ) )
            return path;

        var fallback = Path.Combine( baseDir, fileName );

        if ( File.Exists( fallback ) )
            return fallback;

        throw new PlatformNotSupportedException(
            $"BouncyHsm PKCS#11 library not found. Expected at '{path}'. " +
            $"Ensure the BouncyHsm.Client NuGet package is referenced." );
    }


    private static (string rid, string fileName) GetPlatformInfo()
    {
        if ( RuntimeInformation.IsOSPlatform( OSPlatform.Windows ) )
        {
            return RuntimeInformation.OSArchitecture switch
            {
                Architecture.X64 => ("win-x64", "BouncyHsm.Pkcs11Lib.dll"),
                Architecture.X86 => ("win-x86", "BouncyHsm.Pkcs11Lib.dll"),
                _ => throw new PlatformNotSupportedException(
                    $"Windows {RuntimeInformation.OSArchitecture} is not supported by BouncyHsm." )
            };
        }

        if ( RuntimeInformation.IsOSPlatform( OSPlatform.Linux ) )
        {
            return ("linux-x64", "BouncyHsm.Pkcs11Lib.so");
        }

        throw new PlatformNotSupportedException(
            $"Platform '{RuntimeInformation.RuntimeIdentifier}' is not supported by BouncyHsm." );
    }
}
