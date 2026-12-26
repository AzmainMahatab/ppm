// Fixture application: a .NET Framework program built for any processor. The end-to-end tests compile
// it with the compiler Windows itself has. It reports like the fixtures beside it (src/fixture.rs).
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;

static class AnyProcessorApp
{
    static int Main(string[] arguments)
    {
        var program = Process.GetCurrentProcess().MainModule.FileName;
        var administrator = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        var engine = Process.GetCurrentProcess().Modules.Cast<ProcessModule>()
            .Any(module => module.ModuleName.StartsWith("redirector", StringComparison.OrdinalIgnoreCase));
        var report = string.Format("administrator={0} engine={1} arguments={2}",
            administrator ? "true" : "false", engine ? "true" : "false", string.Join("|", arguments));
        File.WriteAllText(
            Path.Combine(Environment.GetEnvironmentVariable("USERPROFILE"), Path.GetFileNameWithoutExtension(program) + ".txt"),
            report);
        return 7;
    }
}
