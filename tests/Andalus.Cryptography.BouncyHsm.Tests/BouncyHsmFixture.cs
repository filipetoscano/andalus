using BouncyHsm.Client;

[assembly: AssemblyFixture( typeof( Andalus.Cryptography.BouncyHsm.Tests.BouncyHsmFixture ) )]

// The PKCS#11 provider logs in on every operation, and a second login while
// another session is open fails with CKR_USER_ALREADY_LOGGED_IN: run serially.
[assembly: CollectionBehavior( CollectionBehavior.CollectionPerAssembly )]

namespace Andalus.Cryptography.BouncyHsm.Tests;

/// <summary>
/// Creates a throwaway slot on a running BouncyHsm (REST API at
/// <c>BOUNCYHSM_URL</c>, default <c>http://localhost:5000/</c>) and deletes it
/// at the end. The PKCS#11 library connects to the TCP endpoint at
/// <c>BOUNCYHSM_PKCS11</c> (default <c>tcp://127.0.0.1:8765</c>), passed
/// through <see cref="BouncyHsmCryptoProviderOptions.Endpoint" />. When no
/// server answers, the tests are skipped, or fail if <c>BOUNCYHSM_URL</c> is set.
/// </summary>
public sealed class BouncyHsmFixture : IAsyncLifetime
{
    /// <summary />
    public const string UserPin = "123456";

    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds( 5 ) };
    private BouncyHsmClient? _client;
    private int? _slotId;


    /// <summary />
    public bool Enabled { get; private set; }

    /// <summary />
    public string Url { get; } = Environment.GetEnvironmentVariable( "BOUNCYHSM_URL" ) ?? "http://localhost:5000/";

    /// <summary />
    public Uri Pkcs11Endpoint { get; } = new Uri( Environment.GetEnvironmentVariable( "BOUNCYHSM_PKCS11" ) ?? "tcp://127.0.0.1:8765" );

    /// <summary />
    public BouncyHsmCryptoProvider Provider { get; private set; } = null!;

    /// <summary />
    public int SlotId => _slotId!.Value;

    /// <summary>
    /// REST client, to create or delete token objects behind the provider's back.
    /// </summary>
    public BouncyHsmClient Client => _client!;


    /// <summary />
    public async ValueTask InitializeAsync()
    {
        _client = new BouncyHsmClient( this.Url, _http );

        try
        {
            await _client.GetVersionsAsync();
        }
        catch ( Exception ex ) when ( ex is HttpRequestException or TaskCanceledException )
        {
            // A server was asked for: skipping would hide that it is down
            if ( string.IsNullOrEmpty( Environment.GetEnvironmentVariable( "BOUNCYHSM_URL" ) ) == false )
                throw new InvalidOperationException( $"BOUNCYHSM_URL is set, but BouncyHsm is not answering at {this.Url}.", ex );

            // No server: tests skip themselves
            return;
        }

        var runId = Guid.NewGuid().ToString( "N" )[ ..8 ];

        var slot = await _client.CreateSlotAsync( new CreateSlotDto()
        {
            Description = $"Andalus tests {runId}",
            IsHwDevice = true,
            Token = new CreateTokenDto()
            {
                Label = $"Andalus-{runId}",
                SerialNumber = null,
                SimulateHwMechanism = true,
                SimulateHwRng = true,
                SimulateProtectedAuthPath = false,
                SimulateQualifiedArea = false,
                SpeedMode = SpeedMode.WithoutRestriction,
                SignaturePin = null,
                SoPin = "12345678",
                UserPin = UserPin,
            },
        } );

        _slotId = slot.SlotId;

        this.Provider = new BouncyHsmCryptoProvider( new BouncyHsmCryptoProviderOptions()
        {
            Endpoint = this.Pkcs11Endpoint,
            SlotId = slot.SlotId,
            UserPin = UserPin,
        } );

        this.Enabled = true;
    }


    /// <summary />
    public async ValueTask DisposeAsync()
    {
        this.Provider?.Dispose();

        if ( _slotId.HasValue == true && _client != null )
            await _client.DeleteSlotAsync( _slotId.Value );

        _http.Dispose();
    }
}
