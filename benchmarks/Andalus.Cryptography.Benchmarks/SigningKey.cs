using System.Security.Cryptography.X509Certificates;

namespace Andalus.Cryptography.Benchmarks;

/// <summary>
/// Key in memory, and its certificate.
/// </summary>
internal sealed class SigningKey : IDisposable
{
    /// <summary />
    public required ICryptoProvider Provider { get; init; }

    /// <summary />
    public required KeyReference Reference { get; init; }

    /// <summary />
    public required X509Certificate2 Certificate { get; init; }


    /// <summary />
    public static async Task<SigningKey> CreateAsync( KeyType keyType )
    {
        var provider = new MemoryCryptoProvider();

        var key = await provider.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = "benchmark",
            KeyType = keyType,
        } );

        var csr = await CsrSigner.CreateAsync( provider, key, new CsrData()
        {
            CommonName = "Benchmark",
            Country = "PT",
        } );

        return new SigningKey()
        {
            Provider = provider,
            Reference = key,
            Certificate = ( await X509.SelfSignAsync( provider, key, csr ) ).ToX509Certificate2(),
        };
    }


    /// <summary />
    public void Dispose() => Certificate.Dispose();
}
