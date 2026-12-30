namespace Andalus.Cryptography.ThalesCadp.Tests;

/// <summary>
/// Options handling, which needs no CADP installation.
/// </summary>
public class OptionsTest
{
    /// <summary />
    [Theory]
    [InlineData( "alice", "secret", null, null, "alice:secret" )]
    [InlineData( "alice", "se:cr||et", null, null, "alice:se:cr||et" )]
    [InlineData( "alice", "secret", "finance", null, "finance||alice:secret" )]
    [InlineData( "alice", "secret", null, "1234", "1234:alice:secret" )]
    [InlineData( "alice", "secret", "finance", "1234", "1234:finance||alice:secret" )]
    public void UserPinFollowsCadpFormat( string username, string password, string? domain, string? connectorPin, string expected )
    {
        var options = new ThalesCadpCryptoProviderOptions()
        {
            Username = username,
            Password = password,
            Domain = domain,
            ConnectorPin = connectorPin,
        };

        Assert.Equal( expected, ThalesCadpCryptoProvider.BuildUserPin( options ) );
    }


    /// <summary />
    [Theory]
    [InlineData( "", "secret", null, null )]
    [InlineData( "alice", "", null, null )]
    [InlineData( null, "secret", null, null )]
    [InlineData( "alice", null, null, null )]
    [InlineData( "ali:ce", "secret", null, null )]
    [InlineData( "ali||ce", "secret", null, null )]
    [InlineData( "alice", "secret", "", null )]
    [InlineData( "alice", "secret", "fin:ance", null )]
    [InlineData( "alice", "secret", "fin||ance", null )]
    [InlineData( "alice", "secret", null, "" )]
    [InlineData( "alice", "secret", null, "12:34" )]
    public void InvalidLoginIsRejected( string? username, string? password, string? domain, string? connectorPin )
    {
        var options = new ThalesCadpCryptoProviderOptions()
        {
            Username = username!,
            Password = password!,
            Domain = domain,
            ConnectorPin = connectorPin,
        };

        Assert.Throws<ArgumentException>( () => ThalesCadpCryptoProvider.BuildUserPin( options ) );
    }


    /// <summary>
    /// The login is checked before anything is loaded.
    /// </summary>
    [Fact]
    public void InvalidLoginIsRejectedFirst()
    {
        Assert.Throws<ArgumentException>( () => new ThalesCadpCryptoProvider( new ThalesCadpCryptoProviderOptions()
        {
            LibraryPath = MissingPath( "libcadp_pkcs11" ),
            Username = "ali:ce",
            Password = "secret",
        } ) );
    }


    /// <summary />
    [Fact]
    public void DefaultLibraryPathIsTheInstallationPath()
    {
        var path = ThalesCadpCryptoProvider.DefaultLibraryPath();

        if ( OperatingSystem.IsWindows() == true )
            Assert.Equal( Path.Combine( Environment.GetFolderPath( Environment.SpecialFolder.ProgramFiles ), @"CipherTrust\CADP_for_C\libcadp_pkcs11.dll" ), path );
        else if ( OperatingSystem.IsLinux() == true )
            Assert.Equal( "/opt/CipherTrust/CADP_for_C/libcadp_pkcs11.so", path );
        else
            Assert.Null( path );
    }


    /// <summary />
    [Fact]
    public void ExistingLibraryPathIsMadeAbsolute()
    {
        var file = Path.GetTempFileName();

        try
        {
            var relative = Path.GetRelativePath( Environment.CurrentDirectory, file );

            Assert.Equal( file, ThalesCadpCryptoProvider.ResolveLibraryPath( relative ) );
        }
        finally
        {
            File.Delete( file );
        }
    }


    /// <summary />
    [Fact]
    public void MissingLibraryIsReported()
    {
        var path = MissingPath( "libcadp_pkcs11" );

        var ex = Assert.Throws<FileNotFoundException>( () => new ThalesCadpCryptoProvider( new ThalesCadpCryptoProviderOptions()
        {
            LibraryPath = path,
            Username = "alice",
            Password = "secret",
        } ) );

        Assert.Equal( path, ex.FileName );
    }


    /// <summary>
    /// A provider which cannot be created leaves the process environment alone.
    /// </summary>
    [Fact]
    public void MissingLibraryLeavesEnvironmentAlone()
    {
        var properties = Path.GetTempFileName();
        var before = Environment.GetEnvironmentVariable( ThalesCadpCryptoProvider.PropertiesVariable );

        try
        {
            Assert.Throws<FileNotFoundException>( () => new ThalesCadpCryptoProvider( new ThalesCadpCryptoProviderOptions()
            {
                LibraryPath = MissingPath( "libcadp_pkcs11" ),
                PropertiesFile = properties,
                Username = "alice",
                Password = "secret",
            } ) );

            Assert.Equal( before, Environment.GetEnvironmentVariable( ThalesCadpCryptoProvider.PropertiesVariable ) );
        }
        finally
        {
            File.Delete( properties );
        }
    }


    /// <summary />
    [Fact]
    public void MissingPropertiesFileIsReported()
    {
        var path = MissingPath( "CADP_PKCS11.properties" );

        var ex = Assert.Throws<FileNotFoundException>( () => ThalesCadpCryptoProvider.ResolvePropertiesFile( path ) );

        Assert.Equal( path, ex.FileName );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.Rsa2048 )]
    [InlineData( KeyType.Rsa3072 )]
    [InlineData( KeyType.Rsa4096 )]
    public void RsaKeysAreSupported( KeyType keyType )
    {
        ThalesCadpCryptoProvider.EnsureSupported( keyType );
    }


    /// <summary />
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.EcdsaP384 )]
    [InlineData( KeyType.EcdsaP521 )]
    [InlineData( KeyType.EcdsaSecp256k1 )]
    public void EcKeysAreNotSupported( KeyType keyType )
    {
        Assert.Throws<NotSupportedException>( () => ThalesCadpCryptoProvider.EnsureSupported( keyType ) );
    }


    /// <summary />
    private static string MissingPath( string name ) => Path.Combine( Path.GetTempPath(), $"{Guid.NewGuid():N}-{name}" );
}
