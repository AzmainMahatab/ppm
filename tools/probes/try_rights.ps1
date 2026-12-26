# Throwaway: how a program is started without administrator rights from an elevated process, and
# whether one that demands them starts without.
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory work -Force | Out-Null
icacls work /grant "*S-1-5-32-545:(OI)(CI)F" /Q | Out-Null
Set-Location work

Set-Content show.cs @'
using System; using System.Runtime.InteropServices; using System.Security.Principal;
class Show {
    [DllImport("advapi32")] static extern bool GetTokenInformation(IntPtr t, int c, out int v, int n, out int r);
    static void Main() {
        var me = WindowsIdentity.GetCurrent();
        int elevated, type, r;
        GetTokenInformation(me.Token, 20, out elevated, 4, out r);
        GetTokenInformation(me.Token, 18, out type, 4, out r);
        string level = "?";
        var ps = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("whoami.exe", "/groups /fo csv /nh") { RedirectStandardOutput = true, UseShellExecute = false });
        foreach (var line in ps.StandardOutput.ReadToEnd().Split('\n')) if (line.Contains("S-1-16-")) level = line.Split(',')[0];
        string write;
        try { System.IO.File.WriteAllText(System.IO.Path.Combine(Environment.GetEnvironmentVariable("LOCALAPPDATA"), "rights.txt"), "x"); write = "ok"; } catch (Exception e) { write = e.GetType().Name; }
        string key;
        try { Microsoft.Win32.Registry.CurrentUser.CreateSubKey("Software\\RightsProbe").SetValue("a", 1); key = "ok"; } catch (Exception e) { key = e.GetType().Name; }
        Console.WriteLine("  elevated=" + elevated + " type=" + type + " admin=" + new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator) + " level=" + level + " owner=" + me.Owner + " user=" + me.User + " profile write=" + write + " key=" + key + " args=" + string.Join("|", Environment.GetCommandLineArgs()));
    }
}
'@
Set-Content admin.manifest @'
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>
'@
$csc = Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v4*\csc.exe" | Select-Object -First 1
& $csc /nologo /out:show.exe show.cs
& $csc /nologo /out:demands.exe /win32manifest:admin.manifest show.cs

Set-Content launch.cs @'
using System; using System.Collections; using System.Runtime.InteropServices; using System.Text;
class Launch {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct SI { public int cb; public string r, d, t; public int x, y, xs, ys, xc, yc, fa, fl; public short sw, cb2; public IntPtr r2, i, o, e; }
    [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr p, t; public int pid, tid; }
    [StructLayout(LayoutKind.Sequential)] struct LABEL { public IntPtr sid; public int attributes; }
    [DllImport("kernel32", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string a, StringBuilder c, IntPtr p, IntPtr t, bool inherit, int f, IntPtr env, string dir, ref SI si, out PI pi);
    [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessAsUserW(IntPtr tok, string a, StringBuilder c, IntPtr p, IntPtr t, bool inherit, int f, IntPtr env, string dir, ref SI si, out PI pi);
    [DllImport("advapi32", SetLastError = true)] static extern bool SaferCreateLevel(int scope, int level, int open, out IntPtr h, IntPtr r);
    [DllImport("advapi32", SetLastError = true)] static extern bool SaferComputeTokenFromLevel(IntPtr h, IntPtr inTok, out IntPtr outTok, int f, IntPtr r);
    [DllImport("advapi32", SetLastError = true)] static extern bool OpenProcessToken(IntPtr p, int a, out IntPtr t);
    [DllImport("advapi32", SetLastError = true)] static extern bool CreateRestrictedToken(IntPtr t, int f, int a, IntPtr b, int c, IntPtr d, int e, IntPtr g, out IntPtr o);
    [DllImport("advapi32", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool ConvertStringSidToSidW(string s, out IntPtr sid);
    [DllImport("advapi32", SetLastError = true)] static extern bool SetTokenInformation(IntPtr t, int c, ref LABEL v, int n);
    [DllImport("kernel32")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32")] static extern int WaitForSingleObject(IntPtr h, int ms);
    [DllImport("kernel32")] static extern bool GetExitCodeProcess(IntPtr h, out int c);
    // launch <self|safer|safer-medium|lua|lua-medium> <none|parent|child> <program>
    static int Main(string[] a) {
        IntPtr token = IntPtr.Zero, own, level;
        OpenProcessToken(GetCurrentProcess(), 0xF01FF, out own);
        if (a[0].StartsWith("safer")) {
            if (!SaferCreateLevel(2, 0x20000, 1, out level, IntPtr.Zero) || !SaferComputeTokenFromLevel(level, IntPtr.Zero, out token, 0, IntPtr.Zero)) { Console.WriteLine("  safer failed " + Marshal.GetLastWin32Error()); return 1; }
        }
        if (a[0].StartsWith("lua") && !CreateRestrictedToken(own, 4, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out token)) { Console.WriteLine("  restricted failed " + Marshal.GetLastWin32Error()); return 1; }
        if (a[0].EndsWith("medium")) {
            var label = new LABEL { attributes = 0x20 };
            ConvertStringSidToSidW("S-1-16-8192", out label.sid);
            if (!SetTokenInformation(token, 25, ref label, Marshal.SizeOf(label) + 12)) Console.WriteLine("  medium failed " + Marshal.GetLastWin32Error());
        }
        var text = new StringBuilder();
        var all = new SortedDictionary();
        foreach (DictionaryEntry e in Environment.GetEnvironmentVariables()) all.Add((string)e.Key, (string)e.Value);
        if (a[1] == "child") all.Add("__COMPAT_LAYER", "RunAsInvoker");
        if (a[1] == "parent") Environment.SetEnvironmentVariable("__COMPAT_LAYER", "RunAsInvoker");
        IntPtr block = Marshal.StringToHGlobalUni(all.Block());
        var si = new SI(); si.cb = Marshal.SizeOf(si); PI pi;
        var command = new StringBuilder("\"" + a[2] + "\" one \"two three\"");
        bool ok = token == IntPtr.Zero ? CreateProcessW(null, command, IntPtr.Zero, IntPtr.Zero, true, 0x400, block, null, ref si, out pi)
            : CreateProcessAsUserW(token, null, command, IntPtr.Zero, IntPtr.Zero, true, 0x400, block, null, ref si, out pi);
        if (!ok) { Console.WriteLine("  create failed " + Marshal.GetLastWin32Error()); return 1; }
        WaitForSingleObject(pi.p, 20000); int code; GetExitCodeProcess(pi.p, out code);
        if (code != 0) Console.WriteLine("  exit code 0x" + code.ToString("X8"));
        return 0;
    }
    class SortedDictionary { System.Collections.Generic.SortedDictionary<string, string> d = new System.Collections.Generic.SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase); public void Add(string k, string v) { d[k] = v; } public string Block() { var s = new StringBuilder(); foreach (var e in d) s.Append(e.Key + "=" + e.Value + "\0"); return s.Append('\0').ToString(); } }
}
'@
& $csc /nologo /out:launch.exe launch.cs

$uac = Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System
"EnableLUA=$($uac.EnableLUA) ConsentPromptBehaviorAdmin=$($uac.ConsentPromptBehaviorAdmin) FilterAdministratorToken=$($uac.FilterAdministratorToken)"
foreach ($token in "self", "safer", "safer-medium", "lua", "lua-medium") {
    foreach ($layer in "none", "child", "parent") {
        foreach ($program in "show.exe", "demands.exe") {
            "$token, switch: $layer, $program"
            ./launch.exe $token $layer $program
        }
    }
}

"== from a process that has no administrator rights"
$lines = foreach ($layer in "none", "child", "parent") { "echo switch: $layer >> basic.txt"; "launch.exe self $layer demands.exe >> basic.txt 2>&1" }
@("cd /d $PWD") + $lines + "echo done >> basic.txt" | Set-Content basic.cmd
runas /trustlevel:0x20000 "$PWD\basic.cmd" | Out-Null
foreach ($i in 1..30) { Start-Sleep 1; if ((Test-Path basic.txt) -and (Get-Content basic.txt -Raw) -match "done") { break } }
Get-Content basic.txt

"== an administrator with UAC, answering its question by itself"
Set-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System ConsentPromptBehaviorAdmin 0
$secret = [guid]::NewGuid().ToString("N") + "aA1!"
$password = ConvertTo-SecureString $secret -AsPlainText -Force
New-LocalUser uacuser -Password $password | Out-Null
Add-LocalGroupMember Administrators uacuser
$outer = "$PWD\uac.cmd"
@(
    "cd /d $PWD"
    "launch.exe self none show.exe > uac.txt 2>&1"
    "powershell -NoProfile -Command `"try { `$p = Start-Process '$PWD\inner.cmd' -Verb RunAs -PassThru -Wait; 'inner exit ' + `$p.ExitCode } catch { `$_.Exception.Message }`" >> uac.txt 2>&1"
    "echo done >> uac.txt"
) | Set-Content uac.cmd
@("cd /d $PWD", "launch.exe self none show.exe > inner.txt 2>&1", "exit /b 7") | Set-Content inner.cmd
Start-Process cmd.exe -ArgumentList "/c", $outer -Credential ([pscredential]::new("uacuser", $password)) -WorkingDirectory C:\Windows\System32
foreach ($i in 1..40) { Start-Sleep 1; if ((Test-Path uac.txt) -and (Get-Content uac.txt -Raw) -match "done") { break } }
"outer:"; Get-Content uac.txt -ErrorAction Ignore
"inner:"; Get-Content inner.txt -ErrorAction Ignore
