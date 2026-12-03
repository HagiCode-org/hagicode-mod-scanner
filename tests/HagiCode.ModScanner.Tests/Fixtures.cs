using System.Reflection;
using System.Reflection.Emit;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using System.Text;
using SuperDucky.Scanner.Protocol;
using SuperDucky.Scanner.Rules;
using Xunit;

namespace SuperDucky.Scanner.Tests;

/// <summary>
/// Inert fixture assemblies, generated at test time. Their methods are never invoked: the Scanner reads
/// them as data, and the tests only check what it reports.
/// </summary>
internal static class Fixtures
{
    public static string NewRoot()
    {
        var root = Path.Combine(Path.GetTempPath(), "sd-scanner-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        return root;
    }

    public static RulePack LoadRules()
    {
        return RulePack.Load(Path.Combine(AppContext.BaseDirectory, "built-in-rules.v1.json"));
    }

    /// <summary>The shipped pack with extra allowlist entries put in front of the real ones.</summary>
    public static RulePack LoadRulesWithAllowlist(params string[] entryJson)
    {
        var text = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "built-in-rules.v1.json"));
        const string marker = "\"allowlist\": [";
        var index = text.IndexOf(marker, StringComparison.Ordinal);
        Assert.True(index >= 0, "the shipped pack has an allowlist block");
        index += marker.Length;
        var inserted = string.Concat(entryJson.Select(e => "\n" + e + ","));
        return RulePack.Parse(text[..index] + inserted + text[index..]);
    }

    public static string Sha256Hex(byte[] bytes) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant();

    /// <summary>One allowlist entry as it appears in the pack. The id follows from the digest unless overridden.</summary>
    public static string AllowlistEntry(string sha, string name = "TestLib", string? reportAs = "SD-PAYLOAD-002", string? id = null, string reason = "test")
    {
        var report = reportAs is null ? "" : $",\"reportAs\":\"{reportAs}\"";
        return $"{{\"id\":\"{id ?? "AL-" + sha[..12].ToUpperInvariant()}\",\"sha256\":\"{sha}\",\"name\":\"{name}\",\"version\":\"1.0\",\"origin\":\"test:origin\",\"reason\":\"{reason}\",\"added\":\"2026-12-02\"{report}}}";
    }

    /// <summary>The rule pack the pre-move Scanner shipped (1.0.0), kept frozen for the golden reports.</summary>
    public static RulePack LoadLegacyRules()
    {
        return RulePack.Load(Path.Combine(AppContext.BaseDirectory, "golden", "rules", "built-in-rules.v1.0.0.json"));
    }

    /// <summary>One entry point that calls each rule family once, plus a P/Invoke declaration.</summary>
    public static string BuildDemo(string path)
    {
        var builder = new PersistedAssemblyBuilder(new AssemblyName("Demo"), typeof(object).Assembly);
        var module = builder.DefineDynamicModule("Demo");
        var type = module.DefineType("Demo.Entry", TypeAttributes.Public | TypeAttributes.Class);

        var run = type.DefineMethod("Run", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes);
        var il = run.GetILGenerator();
        il.Emit(OpCodes.Ldstr, "cmd.exe");
        il.Emit(OpCodes.Call, typeof(System.Diagnostics.Process).GetMethod("Start", [typeof(string)])!);
        il.Emit(OpCodes.Pop);
        il.Emit(OpCodes.Ldstr, "a.txt");
        il.Emit(OpCodes.Ldstr, "b");
        il.Emit(OpCodes.Call, typeof(File).GetMethod("WriteAllText", [typeof(string), typeof(string)])!);
        il.Emit(OpCodes.Newobj, typeof(System.Net.Http.HttpClient).GetConstructor(Type.EmptyTypes)!);
        il.Emit(OpCodes.Pop);
        il.Emit(OpCodes.Ldstr, "plugin.dll");
        il.Emit(OpCodes.Call, typeof(System.Reflection.Assembly).GetMethod("LoadFrom", [typeof(string)])!);
        il.Emit(OpCodes.Pop);
        il.Emit(OpCodes.Ret);

        var native = type.DefinePInvokeMethod(
            "GetTick",
            "kernel32.dll",
            "GetTickCount",
            MethodAttributes.Public | MethodAttributes.Static | MethodAttributes.PinvokeImpl,
            CallingConventions.Standard,
            typeof(uint),
            Type.EmptyTypes,
            CallingConvention.Winapi,
            CharSet.Ansi);
        native.SetImplementationFlags(MethodImplAttributes.PreserveSig);

        type.CreateType();
        builder.Save(path);
        return path;
    }

    /// <summary>A method that only writes to the console: analyzed code with no rule match.</summary>
    public static string BuildQuiet(string path)
    {
        var builder = new PersistedAssemblyBuilder(new AssemblyName("Quiet"), typeof(object).Assembly);
        var module = builder.DefineDynamicModule("Quiet");
        var type = module.DefineType("Quiet.Entry", TypeAttributes.Public | TypeAttributes.Class);
        var run = type.DefineMethod("Run", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes);
        var il = run.GetILGenerator();
        il.Emit(OpCodes.Ldstr, "hello");
        il.Emit(OpCodes.Call, typeof(Console).GetMethod("WriteLine", [typeof(string)])!);
        il.Emit(OpCodes.Ret);
        type.CreateType();
        builder.Save(path);
        return path;
    }

    /// <summary>A dependency assembly with one method that user assemblies can call.</summary>
    public static string BuildDependency(string path)
    {
        var builder = new PersistedAssemblyBuilder(new AssemblyName("Dep"), typeof(object).Assembly);
        var module = builder.DefineDynamicModule("Dep");
        var type = module.DefineType("Dep.Helper", TypeAttributes.Public | TypeAttributes.Class);
        var ping = type.DefineMethod("Ping", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes);
        ping.GetILGenerator().Emit(OpCodes.Ret);
        type.CreateType();
        builder.Save(path);
        return path;
    }

    /// <summary>An assembly that calls Dep.Helper.Ping, so it references the Dep assembly.</summary>
    public static string BuildUser(string path, string depPath)
    {
        // A fresh collectible context per call: the same assembly name cannot be loaded twice into the default
        // context. Windows keeps a loaded assembly's file locked, so the context is unloaded and collected before
        // returning; otherwise the test cannot delete Dep.dll afterwards.
        var context = new AssemblyLoadContext("dep-" + Guid.NewGuid().ToString("N"), isCollectible: true);
        EmitUser(path, context, depPath);
        context.Unload();
        for (var i = 0; i < 3; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
        return path;
    }

    private static void EmitUser(string path, AssemblyLoadContext context, string depPath)
    {
        var dep = context.LoadFromAssemblyPath(depPath);
        var ping = dep.GetType("Dep.Helper")!.GetMethod("Ping")!;

        var builder = new PersistedAssemblyBuilder(new AssemblyName("User"), typeof(object).Assembly);
        var module = builder.DefineDynamicModule("User");
        var type = module.DefineType("User.Entry", TypeAttributes.Public | TypeAttributes.Class);
        var run = type.DefineMethod("Run", MethodAttributes.Public | MethodAttributes.Static, typeof(void), Type.EmptyTypes);
        var il = run.GetILGenerator();
        il.Emit(OpCodes.Call, ping);
        il.Emit(OpCodes.Ret);
        type.CreateType();
        builder.Save(path);
    }

    public static string WriteBytes(string path, string text)
    {
        File.WriteAllBytes(path, Encoding.ASCII.GetBytes(text));
        return path;
    }

    /// <summary>
    /// A PE image with valid headers and no CLI header: a native binary. It has no sections and no code, and
    /// the CLI directory is zero.
    /// </summary>
    public static string WriteNativePe(string path)
    {
        var image = new byte[0x200];
        image[0] = (byte)'M';
        image[1] = (byte)'Z';
        BitConverter.GetBytes(0x40).CopyTo(image, 0x3C);
        var pe = 0x40;
        image[pe] = (byte)'P';
        image[pe + 1] = (byte)'E';
        BitConverter.GetBytes((ushort)0x8664).CopyTo(image, pe + 4);     // machine: x64
        BitConverter.GetBytes((ushort)0).CopyTo(image, pe + 6);           // no sections
        BitConverter.GetBytes((ushort)0xF0).CopyTo(image, pe + 20);       // optional header size
        BitConverter.GetBytes((ushort)0x0022).CopyTo(image, pe + 22);     // executable, large address aware

        var opt = pe + 24;
        BitConverter.GetBytes((ushort)0x20B).CopyTo(image, opt);          // PE32+
        BitConverter.GetBytes(0x1000u).CopyTo(image, opt + 32);           // section alignment
        BitConverter.GetBytes(0x200u).CopyTo(image, opt + 36);            // file alignment
        BitConverter.GetBytes(0x200u).CopyTo(image, opt + 60);            // size of headers
        BitConverter.GetBytes((ushort)3).CopyTo(image, opt + 68);         // subsystem: console
        BitConverter.GetBytes(16u).CopyTo(image, opt + 108);              // number of data directories
        File.WriteAllBytes(path, image);
        return path;
    }

    public static ScanRequest Request(string root, string source, IEnumerable<TargetInput> targets, string gameId = "probably-stolen")
    {
        return new ScanRequest
        {
            SchemaVersion = 1,
            RequestId = "req-" + Guid.NewGuid().ToString("N")[..8],
            GameId = gameId,
            ModRef = new ModRef { Source = "Local", Id = "demo-mod" },
            SnapshotId = "snap-1",
            InputRoot = root,
            Scope = new ScopeInput
            {
                Source = source,
                Targets = targets.ToList(),
            },
            Capabilities = new CapabilityInput { Status = "unavailable" },
        };
    }

    public static TargetInput Captured(string relative) => new() { Path = relative, Captured = true };
}
