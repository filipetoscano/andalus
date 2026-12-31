using Andalus.Cryptography.Xml.Internals;
using System.Security.Cryptography;

namespace Andalus.Cryptography.Xml.Tests.Internals;

/// <summary />
public class HashCapturingRsaTests
{
    /// <summary />
    [Fact]
    public void SignHashRecordsHash()
    {
        var algo = new HashCapturingRsa( "Key#Rsa2048" );
        var hash = SHA256.HashData( "data"u8 );

        Assert.Null( algo.Hash );
        Assert.Empty( algo.SignHash( hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1 ) );
        Assert.Equal( hash, algo.Hash );
    }


    /// <summary />
    [Fact]
    public void SignHashRejectsPss()
    {
        var algo = new HashCapturingRsa( "Key#Rsa2048" );

        Assert.Throws<NotSupportedException>( () => algo.SignHash( new byte[ 32 ], HashAlgorithmName.SHA256, RSASignaturePadding.Pss ) );
        Assert.Null( algo.Hash );
    }


    /// <summary />
    [Fact]
    public void KeyTypeMustBeRsa()
    {
        Assert.Throws<ArgumentException>( () => new HashCapturingRsa( "Key#EcdsaP256" ) );
    }


    /// <summary />
    [Fact]
    public void ExportParameters()
    {
        var algo = new HashCapturingRsa( "Key#Rsa2048" );

        Assert.Throws<NotSupportedException>( () => algo.ExportParameters( false ) );
    }


    /// <summary />
    [Fact]
    public void ImportParameters()
    {
        var algo = new HashCapturingRsa( "Key#Rsa2048" );

        Assert.Throws<NotSupportedException>( () => algo.ImportParameters( default! ) );
    }


    /// <summary />
    [Fact]
    public void VerifyHash()
    {
        var algo = new HashCapturingRsa( "Key#Rsa2048" );

        Assert.Throws<NotSupportedException>( () =>
            algo.VerifyHash( new byte[ 32 ], new byte[ 32 ], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1 ) );
    }
}
