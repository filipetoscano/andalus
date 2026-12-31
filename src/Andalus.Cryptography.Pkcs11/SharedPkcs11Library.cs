using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using System.Reflection;
using System.Runtime.InteropServices;

namespace Andalus.Cryptography.Pkcs11;

/// <summary />
internal sealed class SharedPkcs11Library
{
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
