using BenchmarkDotNet.Running;

namespace Andalus.Cryptography.Benchmarks;

/// <summary />
public class Program
{
    /// <summary>
    /// Runs the benchmarks chosen in the arguments, such as <c>--filter *Xml*</c>;
    /// without any, asks which.
    /// </summary>
    public static void Main( string[] args )
    {
        BenchmarkSwitcher.FromAssembly( typeof( Program ).Assembly ).Run( args );
    }
}
