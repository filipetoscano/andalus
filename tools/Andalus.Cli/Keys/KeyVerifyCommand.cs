using Andalus.Cryptography;
using McMaster.Extensions.CommandLineUtils;
using Spectre.Console;
using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;

namespace Andalus.Cli.Keys;

/// <summary />
[Command( "verify", Description = "Verify a signature" )]
public class KeyVerifyCommand
{
    private readonly ICryptoProvider _crypto;


    /// <summary />
    public KeyVerifyCommand( ICryptoProvider cp )
    {
        _crypto = cp;
    }


    /// <summary />
    [Argument( 0, Description = "Key reference" )]
    [Required]
    public string? KeyReference { get; set; }

    /// <summary />
    [Argument( 1, Description = "Hash" )]
    [Required]
    public string? Hash { get; set; }

    /// <summary />
    [Argument( 2, Description = "Signature" )]
    [Required]
    public string? Signature { get; set; }

    /// <summary />
    [Option( "-n|--hash-algo", CommandOptionType.SingleValue, Description = "Hash algorithm name" )]
    public string HashAlgorithmName { get; set; } = "SHA256";


    /// <summary />
    public async Task<int> OnExecuteAsync()
    {
        var han = new HashAlgorithmName( this.HashAlgorithmName! );

        var hash = Convert.FromBase64String( this.Hash! );
        var sign = Convert.FromBase64String( this.Signature! );

        var isValid = await _crypto.VerifyHashAsync( this.KeyReference!, hash, sign, han );

        if ( isValid == false )
        {
            AnsiConsole.MarkupLine( "[red]nok[/]: signature is invalid" );
            return 1;
        }

        AnsiConsole.MarkupLine( "[green]ok[/]: signature is valid" );
        return 0;
    }
}
