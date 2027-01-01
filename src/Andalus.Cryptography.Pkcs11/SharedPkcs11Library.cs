using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Andalus.Cryptography.Pkcs11;

/// <summary />
internal sealed class SharedPkcs11Library
{
    /// <summary>
    /// Key for the hashes in <see cref="_logins" />: different in each process.
    /// </summary>
    private static readonly byte[] _pinKey = RandomNumberGenerator.GetBytes( 32 );

    /// <summary>
    /// Hash of the PIN which last logged in to each slot. Also the lock for logins.
    /// </summary>
    private readonly Dictionary<ulong, byte[]> _logins = new();

    /// <summary />
    private int _refCount;

    /// <summary />
    public IPkcs11Library Library { get; }


    /// <summary>
    /// Pkcs11Interop imports <c>dlopen</c> from <c>libdl</c>, but Linux systems
    /// without the C development files only have <c>libdl.so.2</c>.
    /// </summary>
    static SharedPkcs11Library()
    {
        if ( OperatingSystem.IsLinux() == false )
            return;

        try
        {
            NativeLibrary.SetDllImportResolver( typeof( Pkcs11InteropFactories ).Assembly, ResolveLibdl );
        }
        catch ( InvalidOperationException )
        {
            // Only one resolver is allowed per assembly: the application has set its own
        }
    }


    /// <summary />
    internal SharedPkcs11Library( string path, Pkcs11InteropFactories factories )
    {
        Library = factories.Pkcs11LibraryFactory.LoadPkcs11Library(
            factories,
            path,
            AppType.MultiThreaded );
    }


    /// <summary>
    /// Logs in the user, unless another session already is.
    /// </summary>
    /// <remarks>
    /// The login state is that of the process: when a session is logged in, the
    /// token does not check the PIN of any other. So this compares it with the one
    /// which logged in, when that was done here.
    /// </remarks>
    /// <exception cref="Pkcs11Exception">
    /// The PIN is wrong, or is not the one which is logged in.
    /// </exception>
    public void Login( ISession session, ulong slotId, string pin )
    {
        var hash = HMACSHA256.HashData( _pinKey, Encoding.UTF8.GetBytes( pin ) );

        // One at a time: otherwise, a login could be in effect, but not yet in the list
        lock ( _logins )
        {
            try
            {
                session.Login( CKU.CKU_USER, pin );
                _logins[ slotId ] = hash;
            }
            catch ( Pkcs11Exception ex ) when ( ex.RV == CKR.CKR_USER_ALREADY_LOGGED_IN )
            {
                if ( _logins.TryGetValue( slotId, out var current ) == true && CryptographicOperations.FixedTimeEquals( current, hash ) == false )
                    throw new Pkcs11Exception( "C_Login (this process is logged in to the token with another PIN)", CKR.CKR_PIN_INCORRECT );
            }
        }
    }


    /// <summary />
    public void AddRef() => Interlocked.Increment( ref _refCount );


    /// <summary />
    public int Release() => Interlocked.Decrement( ref _refCount );


    /// <summary />
    public int References => Volatile.Read( ref _refCount );


    /// <summary>
    /// Returns zero to fall back to the default resolution.
    /// </summary>
    private static IntPtr ResolveLibdl( string libraryName, Assembly assembly, DllImportSearchPath? searchPath )
    {
        if ( libraryName == "libdl" && NativeLibrary.TryLoad( "libdl.so.2", out var handle ) == true )
            return handle;

        return IntPtr.Zero;
    }
}
