using Amazon.KeyManagementService;
using Andalus.Cryptography;
using Andalus.Cryptography.AwsKms;
using Andalus.Cryptography.BouncyHsm;
using Andalus.Cryptography.GoogleKms;
using Andalus.Cryptography.KeyVault;
using McMaster.Extensions.CommandLineUtils;
using Microsoft.Extensions.DependencyInjection;
using System.Reflection;

namespace Andalus.Cli;

/// <summary />
[Command( "andalus", Description = "" )]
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
        var app = new CommandLineApplication<Program>();

        var svc = new ServiceCollection();
        svc.AddOptions();

        svc.AddSingleton<ICryptoProvider>( x =>
        {
            var provConfig = Environment.GetEnvironmentVariable( "ANDALUS_CRYPTO_PROVIDER" )?.ToLowerInvariant() ?? "file";
            var prov = Enum.Parse<CryptoProvider>( provConfig, true );

            if ( prov == CryptoProvider.File )
            {
                var ks = new FilesystemKeyStore( new FilesystemKeyStoreOptions()
                {
                    RootDirectory = Path.Combine( Environment.CurrentDirectory, "keyvault" ),
                } );

                return new KeyStoreCryptoProvider( ks );
            }
            else if ( prov == CryptoProvider.Bouncy )
            {
                var slotId = int.Parse( Environment.GetEnvironmentVariable( "ANDALUS_BOUNCY_SLOTID" ) ?? "1" );
                var userPin = Environment.GetEnvironmentVariable( "ANDALUS_BOUNCY_USERPIN" ) ?? "";

                return new BouncyHsmCryptoProvider( new BouncyHsmCryptoProviderOptions()
                {
                    SlotId = slotId,
                    UserPin = userPin,
                } );
            }
            else if ( prov == CryptoProvider.KeyVault )
            {
                var kvid = Environment.GetEnvironmentVariable( "ANDALUS_KEYVAULT" ) ?? throw new ApplicationException( "Missing ANDALUS_KEYVAULT" );

                return new KeyVaultCryptoProvider( new KeyVaultCryptoProviderOptions()
                {
                    VaultId = new Uri( kvid ),
                    KeyExchangeKeyName = Environment.GetEnvironmentVariable( "ANDALUS_KEYVAULT_KEK" ),
                } );
            }
            else if ( prov == CryptoProvider.AwsKms )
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
            else if ( prov == CryptoProvider.GcpKms )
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
            else
            {
                throw new NotSupportedException();
            }
        } );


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
            Console.WriteLine( "ftl: unhandled exception during setup" );
            Console.WriteLine( ex.ToString() );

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
            Console.WriteLine( "err: " + ex.Message );

            return 2;
        }
        catch ( CommandParsingException ex )
        {
            Console.WriteLine( "err: " + ex.Message );

            return 2;
        }
        catch ( Exception ex )
        {
            Console.WriteLine( "ftl: unhandled exception during execution" );
            Console.WriteLine( ex.ToString() );

            return 2;
        }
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
