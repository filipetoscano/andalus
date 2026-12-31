using Andalus.Cryptography.Xml.Internals;
using System.Security.Cryptography;

namespace Andalus.Cryptography.Xml.Tests.Internals;

/// <summary />
public class HashCapturingEcdsaTests
{
    /// <summary />
    [Fact]
    public void SignHashRecordsHash()
    {
        var algo = new HashCapturingEcdsa( "Key#EcdsaP256" );
        var hash = SHA256.HashData( "data"u8 );

        Assert.Null( algo.Hash );
        Assert.Empty( algo.SignHash( hash ) );
        Assert.Equal( hash, algo.Hash );
    }


    /// <summary />
    [Fact]
    public void KeyTypeMustBeEcdsa()
    {
        Assert.Throws<ArgumentException>( () => new HashCapturingEcdsa( "Key#Rsa2048" ) );
    }


    /// <summary />
    [Fact]
    public void ExportParameters()
    {
        var algo = new HashCapturingEcdsa( "Key#EcdsaP256" );

        Assert.Throws<NotSupportedException>( () => algo.ExportParameters( false ) );
    }


    /// <summary />
    [Fact]
    public void ExportExplicitParameters()
    {
        var algo = new HashCapturingEcdsa( "Key#EcdsaP256" );

        Assert.Throws<NotSupportedException>( () => algo.ExportExplicitParameters( false ) );
    }


    /// <summary />
    [Fact]
    public void ImportParameters()
    {
        var algo = new HashCapturingEcdsa( "Key#EcdsaP256" );

        Assert.Throws<NotSupportedException>( () => algo.ImportParameters( default ) );
    }


    /// <summary />
    [Fact]
    public void GenerateKey()
    {
        var algo = new HashCapturingEcdsa( "Key#EcdsaP256" );

        Assert.Throws<NotSupportedException>( () => algo.GenerateKey( ECCurve.NamedCurves.nistP256 ) );
    }


    /// <summary />
    [Fact]
    public void VerifyHash()
    {
        var algo = new HashCapturingEcdsa( "Key#EcdsaP256" );

        Assert.Throws<NotSupportedException>( () => algo.VerifyHash( new byte[ 32 ], new byte[ 64 ] ) );
    }
}
