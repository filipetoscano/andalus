using Amazon.KeyManagementService;
using Andalus.Cryptography;
using Andalus.Cryptography.AwsKms;
using Andalus.Cryptography.BouncyHsm;
using Andalus.Cryptography.GoogleKms;
using Andalus.Cryptography.KeyVault;
using Azure.Identity;
using McMaster.Extensions.CommandLineUtils;
using Microsoft.Extensions.DependencyInjection;
using System.Reflection;

namespace Andalus.Cli;

/// <summary />
[Command( "andalus", Description = "HSM crypto swiss-knife" )]
[Subcommand( typeof( CertificateCommand ) )]
[Subcommand( typeof( CsrCommand ) )]
[Subcommand( typeof( HashCommand ) )]
[Subcommand( typeof( KeyCommand ) )]
[Subcommand( typeof( UblCommand ) )]
[Subcommand( typeof( XmlCommand ) )]
[VersionOptionFromMember( MemberName = nameof( GetVersion ) )]
public class Program
{
    /// <summary />
    public static int Main( string[] args )
    {
        /*
         * 
         */
        ICryptoProvider prov;

        try
        {
            var provider = GetCryptoProvider();

            prov = provider switch
            {
                CryptoProvider.AwsKms => CreateAwsKmsCryptoProvider(),
                CryptoProvider.Bouncy => CreateBouncyHsmCryptoProvider(),
                CryptoProvider.File => CreateFileCryptoProvider(),
                CryptoProvider.GcpKms => CreateGoogleKmsCryptoProvider(),
                CryptoProvider.KeyVault => CreateKeyVaultCryptoProvider(),

                _ => throw new ApplicationException( $"Provider '{provider}' is not implemented" )
            };
        }
        catch ( ApplicationException ex )
        {
            Console.Error.WriteLine( ex.Message );

            return 2;
        }


        /*
         * 
         */
        var app = new CommandLineApplication<Program>();

        var svc = new ServiceCollection();
        svc.AddOptions();
        svc.AddSingleton<ICryptoProvider>( prov );

        using var sp = svc.BuildServiceProvider();


        /*
         * 
         */
        try
        {
            app.Conventions
                .UseDefaultConventions()
                .UseConstructorInjection( sp );
        }
        catch ( Exception ex )
        {
            Console.Error.WriteLine( "ftl: unhandled exception during setup" );
            Console.Error.WriteLine( ex.ToString() );

            return 2;
        }


        /*
         * Ctrl+C cancels the token which commands receive. The first one keeps
         * the process alive, so that a command can cancel its provider call and
         * exit; a second one terminates it, as usual.
         */
        var cancelKeyPresses = 0;

        Console.CancelKeyPress += ( _, e ) =>
        {
            if ( Interlocked.Increment( ref cancelKeyPresses ) == 1 )
                e.Cancel = true;
        };


        /*
         * 
         */
        try
        {
            return app.Execute( args );
        }
        catch ( OperationCanceledException )
        {
            Console.WriteLine( "err: cancelled" );

            return 130;
        }
        catch ( UnrecognizedCommandParsingException ex )
        {
            Console.Error.WriteLine( "err: " + ex.Message );

            return 2;
        }
        catch ( CommandParsingException ex )
        {
            Console.Error.WriteLine( "err: " + ex.Message );

            return 2;
        }
        catch ( Exception ex )
        {
            Console.Error.WriteLine( "ftl: unhandled exception during execution" );
            Console.Error.WriteLine( ex.ToString() );

            return 2;
        }
    }


    /// <summary />
    private static CryptoProvider GetCryptoProvider()
    {
        var config = Environment.GetEnvironmentVariable( "ANDALUS_PROVIDER" )?.ToLowerInvariant() ?? "file";

        if ( Enum.TryParse<CryptoProvider>( config, true, out var prov ) == false )
            throw new ApplicationException( $"Value '{config}' is an invalid crypto provider" );

        if ( Enum.IsDefined<CryptoProvider>( prov ) == false )
            throw new ApplicationException( $"Value '{prov}' is an invalid crypto provider" );

        return prov;
    }


    /// <summary />
    private static ICryptoProvider CreateAwsKmsCryptoProvider()
    {
        var profileName = Environment.GetEnvironmentVariable( "ANDALUS_AWS_PROFILE" ) ?? throw new ApplicationException( "Missing ANDALUS_AWS_PROFILE" );

        var chain = new Amazon.Runtime.CredentialManagement.CredentialProfileStoreChain();
        chain.TryGetAWSCredentials( profileName, out var credentials );

        var client = new AmazonKeyManagementServiceClient( credentials );

        return new AwsKmsCryptoProvider( new AwsKmsCryptoProviderOptions()
        {
            KmsClient = client,
        } );
    }


    /// <summary />
    private static ICryptoProvider CreateBouncyHsmCryptoProvider()
    {
        var slotId = int.Parse( Environment.GetEnvironmentVariable( "ANDALUS_BOUNCY_SLOTID" ) ?? "1" );
        var userPin = Environment.GetEnvironmentVariable( "ANDALUS_BOUNCY_USERPIN" ) ?? "";

        return new BouncyHsmCryptoProvider( new BouncyHsmCryptoProviderOptions()
        {
            SlotId = slotId,
            UserPin = userPin,
        } );
    }


    /// <summary />
    private static ICryptoProvider CreateFileCryptoProvider()
    {
        var ks = new FilesystemKeyStore( new FilesystemKeyStoreOptions()
        {
            RootDirectory = Path.Combine( Environment.CurrentDirectory, "keyvault" ),
        } );

        return new KeyStoreCryptoProvider( ks );
    }


    /// <summary />
    private static ICryptoProvider CreateGoogleKmsCryptoProvider()
    {
        // Credentials come from Application Default Credentials
        var projectId = Environment.GetEnvironmentVariable( "ANDALUS_GCP_PROJECT" ) ?? throw new ApplicationException( "Missing ANDALUS_GCP_PROJECT" );
        var locationId = Environment.GetEnvironmentVariable( "ANDALUS_GCP_LOCATION" ) ?? throw new ApplicationException( "Missing ANDALUS_GCP_LOCATION" );
        var keyRingId = Environment.GetEnvironmentVariable( "ANDALUS_GCP_KEYRING" ) ?? throw new ApplicationException( "Missing ANDALUS_GCP_KEYRING" );

        return new GoogleKmsCryptoProvider( new GoogleKmsCryptoProviderOptions()
        {
            ProjectId = projectId,
            LocationId = locationId,
            KeyRingId = keyRingId,
            ImportJobId = Environment.GetEnvironmentVariable( "ANDALUS_GCP_IMPORTJOB" ),
        } );
    }


    /// <summary />
    private static ICryptoProvider CreateKeyVaultCryptoProvider()
    {
        var kvid = Environment.GetEnvironmentVariable( "ANDALUS_KEYVAULT" ) ?? throw new ApplicationException( "Missing ANDALUS_KEYVAULT" );
        var cred = new DefaultAzureCredential();

        return new KeyVaultCryptoProvider( new KeyVaultCryptoProviderOptions()
        {
            VaultId = new Uri( kvid ),
            TokenCredential = cred,
            KeyExchangeKeyName = Environment.GetEnvironmentVariable( "ANDALUS_KEYVAULT_KEK" ),
        } );
    }


    /// <summary />
    private static string GetVersion()
    {
        return typeof( Program ).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;
    }


    /// <summary />
    public int OnExecute( CommandLineApplication app )
    {
        app.ShowHelp();
        return 1;
    }
}
