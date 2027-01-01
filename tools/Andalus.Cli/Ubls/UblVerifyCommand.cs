using Andalus.Cryptography;
using Andalus.Cryptography.Xml;
using Andalus.Xml.Ubl;
using McMaster.Extensions.CommandLineUtils;
using Spectre.Console;
using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Xml;

namespace Andalus.Cli.Ubls;

/// <summary />
[Command( "verify", Description = "" )]
public class UblVerifyCommand
{
    private readonly ICryptoProvider _crypto;


    /// <summary />
    public UblVerifyCommand( ICryptoProvider cp )
    {
        _crypto = cp;
    }


    /// <summary />
    [Argument( 0, Description = "" )]
    [Required]
    [FileExists]
    public string? InputPath { get; set; }

    /// <summary />
    [Option( "-r|--role", CommandOptionType.MultipleValue, Description = "Role of a signature to accept; repeat for several (default: Issuer)" )]
    public string[]? Roles { get; set; }

    /// <summary />
    [Option( "-d|--detailed", CommandOptionType.NoValue, Description = "" )]
    public bool Detailed { get; set; }

    /// <summary />
    [Option( "--json", CommandOptionType.NoValue, Description = "" )]
    public bool InJson { get; set; }


    /// <summary />
    public int OnExecute()
    {
        var doc = new XmlDocument();
        doc.PreserveWhitespace = true;
        doc.Load( this.InputPath! );

        if ( XmlDigSig.IsSigned( doc ) == false )
        {
            AnsiConsole.MarkupLine( "[red]nok[/]: document is not signed" );
            return 1;
        }


        /*
         * 
         */
        var roles = this.Roles is { Length: > 0 } ? this.Roles : [ "Issuer" ];
        var result = XmlDigSig.Verify( doc, allowedXPaths: UblExtensionPlacement.GetXPathExclusions( roles ) );

        if ( this.InJson == true )
        {
            var json = JsonSerializer.Serialize( result, new JsonSerializerOptions()
            {
                WriteIndented = true,
            } );

            Console.WriteLine( json );
            return ( result.IsValid == true ) ? 0 : 1;
        }


        /*
         * 
         */
        if ( this.Detailed == true )
        {
            var table = new Table();
            table.Border = TableBorder.SimpleHeavy;
            table.AddColumn( "V?" );
            table.AddColumn( "Id" );
            table.AddColumn( "Ref" );
            table.AddColumn( "Digest" );

            foreach ( var row in result.Signatures )
            {
                table.AddRow(
                    new Markup( row.IsValid ? "[green]ok[/]" : "[red]nok[/]" ),
                    new Markup( row.Id ?? "" ),
                    new Markup( row.RefUri ),
                    new Markup( row.DigestValue )
                );
            }

            AnsiConsole.Write( table );
        }


        /*
         * 
         */
        var isOk = result.IsValid;

        if ( isOk == false )
        {
            AnsiConsole.MarkupLine( "[red]nok[/]: signature is invalid" );

            foreach ( var signature in result.Signatures.Where( x => x.Error != null ) )
                AnsiConsole.MarkupLine( "[red]nok[/]: " + Markup.Escape( signature.Error! ) );

            return 1;
        }

        AnsiConsole.MarkupLine( "[green]ok[/]: signature is valid" );
        AnsiConsole.MarkupLine( "[yellow]warn[/]: checked against the certificate in the document, not a trusted one: signed by " + Markup.Escape( Signers( result ) ) );
        return 0;
    }


    /// <summary />
    private static string Signers( VerifyResult result )
    {
        return string.Join( "; ", result.Signatures.Select( x => x.CertificateSubject ?? "(no certificate)" ).Distinct() );
    }
}
