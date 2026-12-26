using System;
using System.Runtime.InteropServices;
using System.Text;

public static class Native
{
    static readonly UIntPtr CurrentUser = (UIntPtr)0x80000001u;
    const uint AllAccess = 0xF003F;

    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    static extern int RegCreateKeyExW(UIntPtr key, string name, int r, string c, uint o, uint access, IntPtr s, out UIntPtr result, out uint d);
    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    static extern int RegOpenKeyExW(UIntPtr key, string name, uint o, uint access, out UIntPtr result);
    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    static extern int RegSetValueExW(UIntPtr key, string name, int r, uint type, byte[] data, int size);
    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    static extern int RegQueryValueExW(UIntPtr key, string name, IntPtr r, out uint type, byte[] data, ref int size);
    [DllImport("advapi32")]
    static extern int RegCloseKey(UIntPtr key);
    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    static extern int RegCreateKeyTransactedW(UIntPtr key, string name, int r, string c, uint o, uint access, IntPtr s, out UIntPtr result, out uint d, IntPtr transaction, IntPtr e);
    [DllImport("ktmw32", CharSet = CharSet.Unicode)]
    static extern IntPtr CreateTransaction(IntPtr s, IntPtr u, int o, int l, int f, int t, string d);
    [DllImport("ktmw32")]
    static extern bool CommitTransaction(IntPtr t);
    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    static extern int RegLoadAppKeyW(string file, out UIntPtr result, uint access, uint o, uint r);
    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    static extern int RegCopyTreeW(UIntPtr source, string name, UIntPtr target);
    [DllImport("advapi32", CharSet = CharSet.Unicode)]
    static extern int RegRenameKey(UIntPtr key, string name, string newName);
    [DllImport("advapi32", CharSet = CharSet.Ansi)]
    static extern int RegDeleteKeyA(UIntPtr key, string name);
    [DllImport("advapi32", CharSet = CharSet.Ansi)]
    static extern int RegDeleteTreeA(UIntPtr key, string name);
    [DllImport("advapi32")]
    static extern int RegNotifyChangeKeyValue(UIntPtr key, bool tree, uint filter, IntPtr ev, bool async);
    [DllImport("kernel32", CharSet = CharSet.Unicode)]
    static extern IntPtr CreateEventW(IntPtr s, bool manual, bool set, string name);
    [DllImport("kernel32")]
    static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("shell32", CharSet = CharSet.Unicode)]
    static extern void SHAddToRecentDocs(uint flags, string path);
    [DllImport("wininet", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool InternetSetCookieW(string url, string name, string data);
    [DllImport("wininet", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool InternetGetCookieW(string url, string name, StringBuilder data, ref int size);
    [DllImport("user32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool SystemParametersInfoW(uint action, uint p, IntPtr v, uint flags);
    [DllImport("kernel32", CharSet = CharSet.Ansi)]
    static extern uint WinExec(string command, uint show);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool WriteProfileStringW(string section, string key, string value);
    [DllImport("kernel32", CharSet = CharSet.Unicode)]
    static extern IntPtr GetModuleHandleW(string name);

    static byte[] Text(string s) { return Encoding.Unicode.GetBytes(s + "\0"); }

    static UIntPtr Create(string path)
    {
        UIntPtr key; uint d;
        int e = RegCreateKeyExW(CurrentUser, path, 0, null, 0, AllAccess, IntPtr.Zero, out key, out d);
        if (e != 0) throw new Exception("create " + path + ": " + e);
        return key;
    }

    static string Read(string path, string name)
    {
        UIntPtr key;
        int e = RegOpenKeyExW(CurrentUser, path, 0, 0x20019, out key);
        if (e != 0) return "no key (" + e + ")";
        string v = ReadFrom(key, name);
        RegCloseKey(key);
        return v;
    }

    static string ReadFrom(UIntPtr key, string name)
    {
        byte[] data = new byte[512]; int size = data.Length; uint type;
        int e = RegQueryValueExW(key, name, IntPtr.Zero, out type, data, ref size);
        return e != 0 ? "no value (" + e + ")" : Encoding.Unicode.GetString(data, 0, size).TrimEnd('\0');
    }

    public static bool HasEngine() { return GetModuleHandleW("redirector64.dll") != IntPtr.Zero; }

    public static bool KeyExists(string path) { return !Read(path, "v").StartsWith("no key"); }

    public static string Transacted(string path)
    {
        IntPtr t = CreateTransaction(IntPtr.Zero, IntPtr.Zero, 0, 0, 0, 0, null);
        UIntPtr key; uint d;
        int c = RegCreateKeyTransactedW(CurrentUser, path, 0, null, 0, AllAccess, IntPtr.Zero, out key, out d, t, IntPtr.Zero);
        int s = c == 0 ? RegSetValueExW(key, "v", 0, 1, Text("kept"), 10) : -1;
        if (c == 0) RegCloseKey(key);
        bool done = CommitTransaction(t);
        return "create " + c + ", set " + s + ", commit " + done + ", read back: " + Read(path, "v");
    }

    public static string PrivateHive(string file)
    {
        UIntPtr hive, key; uint d;
        int l = RegLoadAppKeyW(file, out hive, AllAccess, 0, 0);
        if (l != 0) return "load " + l;
        int c = RegCreateKeyExW(hive, "Settings", 0, null, 0, AllAccess, IntPtr.Zero, out key, out d);
        int s = c == 0 ? RegSetValueExW(key, "v", 0, 1, Text("kept"), 10) : -1;
        string r = c == 0 ? ReadFrom(key, "v") : "-";
        return "load 0, create " + c + ", set " + s + ", read back: " + r;
    }

    public static string CopyTree(string path)
    {
        UIntPtr from = Create(path + "\\from"); RegSetValueExW(Create(path + "\\from\\sub"), "v", 0, 1, Text("kept"), 10); UIntPtr to = Create(path + "\\to");
        RegSetValueExW(from, "v", 0, 1, Text("kept"), 10);
        int e = RegCopyTreeW(from, null, to);
        return "copy " + e + ", read back: " + Read(path + "\\to", "v") + ", subkey: " + Read(path + "\\to\\sub", "v");
    }

    public static string Rename(string path)
    {
        UIntPtr key = Create(path + "\\old");
        RegSetValueExW(key, "v", 0, 1, Text("kept"), 10); RegCloseKey(key);
        UIntPtr parent = Create(path);
        int e = RegRenameKey(parent, "old", "new");
        return "rename " + e + ", new: " + Read(path + "\\new", "v") + ", old: " + Read(path + "\\old", "v");
    }

    public static string AnsiDelete(string path)
    {
        Create(path + "\\one"); Create(path + "\\two\\sub");
        int a = RegDeleteKeyA(CurrentUser, path + "\\one");
        int b = RegDeleteTreeA(CurrentUser, path + "\\two");
        return "delete " + a + ", tree " + b + ", one: " + Read(path + "\\one", "v") + ", two: " + Read(path + "\\two", "v");
    }

    public static string Notify(string path)
    {
        UIntPtr key = Create(path);
        IntPtr ev = CreateEventW(IntPtr.Zero, true, false, null);
        int e = RegNotifyChangeKeyValue(key, true, 5, ev, true);
        RegSetValueExW(key, "v", 0, 1, Text("new"), 8);
        return "notify " + e + ", told of the change: " + (WaitForSingleObject(ev, 3000) == 0);
    }

    public static void Recent(string path) { SHAddToRecentDocs(3, path); }

    public static bool SetCookie() { return InternetSetCookieW("http://ppm-survey.test/", null, "kind=survey; expires=Sat, 01-Jan-2033 00:00:00 GMT"); }

    public static string GetCookie()
    {
        var b = new StringBuilder(512); int n = b.Capacity;
        return InternetGetCookieW("http://ppm-survey.test/", null, b, ref n) ? b.ToString() : "none";
    }

    public static bool KeyboardDelay(int delay) { return SystemParametersInfoW(0x17, (uint)delay, IntPtr.Zero, 1); }
    public static uint Exec(string command) { return WinExec(command, 0); }
    public static bool ProfileString() { return WriteProfileStringW("ppm-survey", "v", "kept"); }
}
