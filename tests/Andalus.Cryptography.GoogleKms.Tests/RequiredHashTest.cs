using System.Reflection;
using System.Security.Cryptography;

namespace Andalus.Cryptography.GoogleKms.Tests;

/// <summary />
public class RequiredHashTest
{
    /// <summary>
    /// The required hash must match the hash in the key version algorithm
    /// which the provider creates for the key type.
    /// </summary>
    [Theory]
    [InlineData( KeyType.EcdsaP256 )]
    [InlineData( KeyType.EcdsaP384 )]
    [InlineData( KeyType.EcdsaSecp256k1 )]
    [InlineData( KeyType.Rsa2048 )]
    [InlineData( KeyType.Rsa3072 )]
    [InlineData( KeyType.Rsa4096 )]
    public void RequiredHashMatchesKeyAlgorithm( KeyType keyType )
    {
        var algorithm = Invoke( "MapKeyType", keyType ).ToString()!;
        var hash = (HashAlgorithmName) Invoke( "MapRequiredHashAlgorithm", keyType );

        Assert.EndsWith( hash.Name!.Replace( "SHA", "Sha" ), algorithm );
    }


    /// <summary />
    private static object Invoke( string name, KeyType keyType )
    {
        var method = typeof( GoogleKmsCryptoProvider ).GetMethod( name, BindingFlags.NonPublic | BindingFlags.Static );

        try
        {
            return method!.Invoke( null, [ keyType ] )!;
        }
        catch ( TargetInvocationException ex )
        {
            throw ex.InnerException!;
        }
    }
}
