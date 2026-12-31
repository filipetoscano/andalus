using Andalus.Cryptography;
using Andalus.Cryptography.Xml;
using Andalus.Cryptography.Xml.Placements;
using McMaster.Extensions.CommandLineUtils;
using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;

namespace Andalus.Cli.Xmls;

/// <summary />
[Command( "sign", Description = "Sign an XML file" )]
public class XmlSignCommand
{
    private readonly ICryptoProvider _crypto;


    /// <summary />
    public XmlSignCommand( ICryptoProvider cp )
    {
        _crypto = cp;
    }


    /// <summary />
    [Argument( 0, Description = "Key reference" )]
    [Required]
    public string? KeyReference { get; set; }

    /// <summary />
    [Argument( 1, Description = "" )]
    [Required]
    [FileExists]
    public string? CertificatePath { get; set; }

    /// <summary />
    [Argument( 2, Description = "" )]
    [Required]
    [FileExists]
    public string? InputPath { get; set; }

    /// <summary />
    [Option( "-t|--type", CommandOptionType.SingleValue, Description = "Output filename" )]
    public SignatureType SignatureType { get; set; } = SignatureType.Enveloping;

    /// <summary />
    [Option( "-o|--output", CommandOptionType.SingleValue, Description = "Output filename" )]
    public string? OutputPath { get; set; }

    /// <summary />
    [Option( "-e|--enveloped", CommandOptionType.SingleValue, Description = "Enveloped signature placement" )]
    public string? EnvelopedPlacement { get; set; }

    /// <summary />
    [Option( "-n|--hash-algo", CommandOptionType.SingleValue, Description = "Hash algorithm name (default: the provider's required hash for the key, otherwise the key type default)" )]
    public string? HashAlgorithm { get; set; }


    /// <summary />
    /// <param name="cancellationToken">Cancelled by Ctrl+C.</param>
    public async Task<int> OnExecuteAsync( CancellationToken cancellationToken )
    {
        var doc = new XmlDocument();
        doc.PreserveWhitespace = true;
        doc.Load( this.InputPath! );

        var x509 = X509CertificateLoader.LoadCertificateFromFile( this.CertificatePath! );


        /*
         * 
         */
        IEnvelopedSignaturePlacement? enveloped = null;

        if ( this.EnvelopedPlacement != null )
        {
            enveloped = this.EnvelopedPlacement switch
            {
                "first" => new FirstChildPlacement(),
                "last" => new LastChildPlacement(),
                _ => throw new InvalidOperationException(),
            };
        }


        /*
         * 
         */
        KeyReference key = this.KeyReference!;
        var han = await _crypto.ResolveHashAlgorithmAsync( key, this.HashAlgorithm is null ? null : new HashAlgorithmName( this.HashAlgorithm.ToUpperInvariant() ), cancellationToken );
        var signed = await XmlDigSig.SignAsync( this.SignatureType, doc, _crypto, key, han, new XmlDigSigOptions()
        {
            AddKeyInfo = KeyInfoPart.Certificate | KeyInfoPart.Issuer,
            Certificate = x509,
            EnvelopedSignaturePlacement = enveloped,
        }, cancellationToken );


        /*
         * 
         */
        if ( this.OutputPath != null )
        {
            using var writer = XmlWriter.Create( this.OutputPath, new XmlWriterSettings
            {
                Indent = false,
                OmitXmlDeclaration = false,
            } );

            signed.WriteTo( writer );
        }
        else
        {
            Console.WriteLine( signed.OuterXml );
        }

        return 0;
    }
}
