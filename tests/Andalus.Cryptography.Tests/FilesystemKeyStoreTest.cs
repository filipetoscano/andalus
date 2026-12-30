namespace Andalus.Cryptography.Tests;

/// <summary />
public class FilesystemKeyStoreTest
{
    /// <summary />
    [Theory]
    [InlineData( "" )]
    [InlineData( "." )]
    [InlineData( ".." )]
    [InlineData( "../outside" )]
    [InlineData( "..\\outside" )]
    [InlineData( "sub/dir" )]
    [InlineData( "C:\\data" )]
    [InlineData( "/etc" )]
    [InlineData( "C:" )]
    [InlineData( "key:stream" )]
    [InlineData( "a|b" )]
    [InlineData( "a?b" )]
    [InlineData( "a*b" )]
    [InlineData( "a<b>" )]
    [InlineData( "a\"b" )]
    [InlineData( "a\tb" )]
    public async Task RejectsKeyIdOutsideStore( string keyId )
    {
        var root = Path.Combine( Environment.CurrentDirectory, "tests-keystore" );
        var sentinel = Path.Combine( Environment.CurrentDirectory, "tests-keystore-sentinel" );
        Directory.CreateDirectory( sentinel );

        var ks = new FilesystemKeyStore( new FilesystemKeyStoreOptions()
        {
            RootDirectory = root,
        } );

        var ct = TestContext.Current.CancellationToken;

        await Assert.ThrowsAsync<ArgumentException>( () => ks.RemoveAsync( keyId, ct ) );
        await Assert.ThrowsAsync<ArgumentException>( () => ks.RetrieveAsync( keyId, ct ) );

        Assert.True( Directory.Exists( root ) );
        Assert.True( Directory.Exists( sentinel ) );
    }
}
