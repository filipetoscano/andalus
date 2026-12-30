using Andalus.Cryptography;
using McMaster.Extensions.CommandLineUtils;
using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;

namespace Andalus.Cli.Keys;

/// <summary />
[Command( "create", Description = "Create a key pair" )]
public class KeyCreateCommand
{
    private readonly ICryptoProvider _crypto;


    /// <summary />
    public KeyCreateCommand( ICryptoProvider cp )
    {
        _crypto = cp;
    }


    /// <summary />
    [Argument( 0, Description = "Name" )]
    [Required]
    public string? KeyName { get; set; }


    /// <summary />
    [Option( "-t|--type", CommandOptionType.SingleValue, Description = "" )]
    public KeyType KeyType { get; set; } = KeyType.EcdsaSecp256k1;

    /// <summary />
    [Option( "-n|--hash-algo", CommandOptionType.SingleValue, Description = "Hash algorithm the key must be able to sign with (default: the key type default)" )]
    public string? HashAlgorithm { get; set; }


    /// <summary />
    public async Task<int> OnExecuteAsync()
    {
        var kp = await _crypto.CreateKeyPairAsync( new KeyCreationOptions()
        {
            KeyName = this.KeyName!,
            KeyType = this.KeyType,
            HashAlgorithm = this.HashAlgorithm is null ? null : new HashAlgorithmName( this.HashAlgorithm.ToUpperInvariant() ),
            Exportable = false,
        } );

        Console.WriteLine( kp );

        return 0;
    }
}
