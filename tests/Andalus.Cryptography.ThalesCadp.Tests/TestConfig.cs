namespace Andalus.Cryptography.ThalesCadp.Tests;

/// <summary>
/// Live tests run against CipherTrust Manager when <c>CADP_USERNAME</c> and
/// <c>CADP_PASSWORD</c> are set, through CADP for C installed on this machine.
/// Optional: <c>CADP_LIBRARY</c>, <c>CADP_PROPERTIES</c>, <c>CADP_SLOT</c>
/// and <c>CADP_DOMAIN</c>.
/// </summary>
internal static class TestConfig
{
    /// <summary />
    internal static bool Enabled => Username != null && Password != null;

    /// <summary />
    private static string? Username => Environment.GetEnvironmentVariable( "CADP_USERNAME" );

    /// <summary />
    private static string? Password => Environment.GetEnvironmentVariable( "CADP_PASSWORD" );


    /// <summary />
    internal static ThalesCadpCryptoProviderOptions Options()
    {
        var slot = Environment.GetEnvironmentVariable( "CADP_SLOT" );

        return new ThalesCadpCryptoProviderOptions()
        {
            LibraryPath = Environment.GetEnvironmentVariable( "CADP_LIBRARY" ),
            PropertiesFile = Environment.GetEnvironmentVariable( "CADP_PROPERTIES" ),
            SlotId = slot != null ? int.Parse( slot ) : 0,
            Username = Username ?? throw new InvalidOperationException( "CADP_USERNAME is not set." ),
            Password = Password ?? throw new InvalidOperationException( "CADP_PASSWORD is not set." ),
            Domain = Environment.GetEnvironmentVariable( "CADP_DOMAIN" ),
        };
    }
}
