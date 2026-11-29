using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;

/// <summary>
/// Trusted probe for the scanner host tests. Every answer is printed as one line:
///   RESULT &lt;check&gt; allowed|denied|value ...
/// Exit code 0 means the operation succeeded, 3 means it was denied or failed.
/// </summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            return 2;
        }

        switch (args[0])
        {
            case "token":
                return OperatingSystem.IsWindows() ? Token() : 2;
            case "read":
                return Attempt("read", () => $"bytes={File.ReadAllBytes(args[1]).Length}");
            case "write":
                return Attempt("write", () =>
                {
                    File.WriteAllText(args[1], "probe");
                    return "written";
                });
            case "connect":
                return Attempt("connect", () => Connect(args[1], int.Parse(args[2])));
            case "alloc":
                try
                {
                    Console.Out.WriteLine($"RESULT alloc allowed {Allocate(int.Parse(args[1]))}");
                    return 0;
                }
                catch (OutOfMemoryException)
                {
                    Console.Out.WriteLine("RESULT alloc denied OutOfMemoryException");
                    return 12;
                }
            case "spawn":
                return Attempt("spawn", () =>
                {
                    using var child = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c exit 0") { UseShellExecute = false, CreateNoWindow = true });
                    return child is null ? "none" : "started";
                });
            case "sleep":
                Thread.Sleep(int.Parse(args[1]));
                Console.Out.WriteLine("RESULT sleep done");
                return 0;
            case "echo":
                using (Stream input = Console.OpenStandardInput())
                using (Stream output = Console.OpenStandardOutput())
                {
                    input.CopyTo(output);
                    output.Flush();
                }

                return 0;
            case "exit":
                return int.Parse(args[1]);
            default:
                return 2;
        }
    }

    private static int Attempt(string name, Func<string> check)
    {
        try
        {
            Console.Out.WriteLine($"RESULT {name} allowed {check()}");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Out.WriteLine($"RESULT {name} denied {ex.GetType().Name}");
            return 3;
        }
    }

    private static string Connect(string address, int port)
    {
        using var client = new TcpClient();
        Task connect = client.ConnectAsync(address, port);
        if (!connect.Wait(TimeSpan.FromSeconds(3)))
        {
            throw new TimeoutException("connect timed out");
        }

        return "connected";
    }

    private static string Allocate(int megabytes)
    {
        var blocks = new List<byte[]>();
        for (int i = 0; i < megabytes; i++)
        {
            var block = new byte[1024 * 1024];
            Array.Fill(block, (byte)1);
            blocks.Add(block);
        }

        return $"mb={blocks.Count}";
    }

    [SupportedOSPlatform("windows")]
    private static int Token()
    {
        if (!OpenProcessToken(GetCurrentProcess(), 0x8, out IntPtr token))
        {
            Console.Out.WriteLine("RESULT token error open");
            return 3;
        }

        int isAppContainer = QueryInt(token, 29);
        var groups = QueryGroups(token);
        bool allApplicationPackages = groups.Contains("S-1-15-2-1");
        bool allRestricted = groups.Contains("S-1-15-2-2");
        int enabledPrivileges = CountEnabledPrivileges(token);
        Console.Out.WriteLine($"RESULT token appcontainer={isAppContainer} allApplicationPackages={(allApplicationPackages ? 1 : 0)} allRestrictedApplicationPackages={(allRestricted ? 1 : 0)} enabledPrivileges={enabledPrivileges}");
        return 0;
    }

    [SupportedOSPlatform("windows")]
    private static int CountEnabledPrivileges(IntPtr token)
    {
        // TokenPrivileges (class 3): DWORD count, then LUID_AND_ATTRIBUTES entries of 12 bytes each (LUID, DWORD attributes).
        GetTokenInformation(token, 3, IntPtr.Zero, 0, out uint needed);
        IntPtr buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!GetTokenInformation(token, 3, buffer, needed, out _))
            {
                return -1;
            }

            int count = Marshal.ReadInt32(buffer);
            int enabled = 0;
            for (int i = 0; i < count; i++)
            {
                uint attributes = unchecked((uint)Marshal.ReadInt32(buffer, sizeof(uint) + i * 12 + 8));
                if ((attributes & 0x2) != 0)
                {
                    enabled++;
                }
            }

            return enabled;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [SupportedOSPlatform("windows")]
    private static int QueryInt(IntPtr token, int infoClass)
    {
        IntPtr buffer = Marshal.AllocHGlobal(4);
        try
        {
            GetTokenInformation(token, infoClass, buffer, 4, out _);
            return Marshal.ReadInt32(buffer);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [SupportedOSPlatform("windows")]
    private static HashSet<string> QueryGroups(IntPtr token)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        GetTokenInformation(token, 2, IntPtr.Zero, 0, out uint needed);
        IntPtr buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!GetTokenInformation(token, 2, buffer, needed, out _))
            {
                return names;
            }

            int count = Marshal.ReadInt32(buffer);
            // TOKEN_GROUPS: DWORD count, then SID_AND_ATTRIBUTES entries aligned to pointer size.
            int offset = IntPtr.Size;
            int entrySize = IntPtr.Size + sizeof(uint) + (IntPtr.Size == 8 ? 4 : 0);
            for (int i = 0; i < count; i++)
            {
                IntPtr sid = Marshal.ReadIntPtr(buffer, offset + i * entrySize);
                names.Add(new SecurityIdentifier(sid).Value);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return names;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr tokenHandle, int tokenInformationClass, IntPtr tokenInformation, uint tokenInformationLength, out uint returnLength);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
}
