namespace Andalus.Cryptography.KeyVault.Tests;

/// <summary />
internal class TestConfig
{
    /// <summary />
    internal static bool Enabled
    {
        get
        {
            return Environment.GetEnvironmentVariable( "AZURE_KEYVAULT" ) != null;
        }
    }


    /// <summary />
    internal static Uri VaultId
    {
        get
        {
            var url = Environment.GetEnvironmentVariable( "AZURE_KEYVAULT" ) ?? throw new InvalidOperationException();

            return new Uri( url );
        }
    }
}
