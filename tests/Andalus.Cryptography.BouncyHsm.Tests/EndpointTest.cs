namespace Andalus.Cryptography.BouncyHsm.Tests;

/// <summary>
/// Configuration string for the native library: needs no server.
/// </summary>
public class EndpointTest
{
    /// <summary />
    [Theory]
    [InlineData( "tcp://127.0.0.1:8765", null, "Server=127.0.0.1; Port=8765;" )]
    [InlineData( "tcp://hsm.local", null, "Server=hsm.local; Port=8765;" )]
    [InlineData( "tcp://10.0.0.5:9000", "", "Server=10.0.0.5; Port=9000;" )]
    [InlineData( "tcp://10.0.0.5:9000", "LogTarget=Console; LogLevel=INFO; Server=old; port=1; Tag=ci", "Server=10.0.0.5; Port=9000; LogTarget=Console; LogLevel=INFO; Tag=ci;" )]
    public void BuildsConfigString( string endpoint, string? existing, string expected )
    {
        Assert.Equal( expected, BouncyHsmCryptoProvider.BuildConfigString( new Uri( endpoint ), existing ) );
    }


    /// <summary />
    [Theory]
    [InlineData( "http://localhost:5000/", true )]
    [InlineData( "https://localhost:5001/", true )]
    [InlineData( "ftp://localhost:8765/", false )]
    public void RejectsNonTcpEndpoint( string endpoint, bool restHint )
    {
        var ex = Assert.Throws<ArgumentException>( () => BouncyHsmCryptoProvider.BuildConfigString( new Uri( endpoint ), null ) );

        Assert.Contains( "tcp://127.0.0.1:8765", ex.Message );
        Assert.Equal( restHint, ex.Message.Contains( "REST API" ) );
    }


    /// <summary />
    [Fact]
    public void RejectsRelativeEndpoint()
    {
        Assert.Throws<ArgumentException>( () => BouncyHsmCryptoProvider.BuildConfigString( new Uri( "/hsm", UriKind.Relative ), null ) );
    }
}
