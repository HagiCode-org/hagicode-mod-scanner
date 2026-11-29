using System.Diagnostics;
using System.Runtime.Versioning;
using SuperDucky.Host.Paths;
using Xunit;

namespace SuperDucky.Host.Tests;

/// <summary>Task 1.2: handle-based path validation and guarded reads. Windows only; needs no privileges beyond symlinks.</summary>
[SupportedOSPlatform("windows")]
public sealed class HostPathTests
{
    [SkippableTheory]
    [InlineData("", "empty")]
    [InlineData("\\Dep.dll", "rooted")]
    [InlineData("C:\\Dep.dll", "rooted")]
    [InlineData("..\\Dep.dll", "traversal")]
    [InlineData("sub\\..\\Dep.dll", "traversal")]
    [InlineData("sub\\\\Dep.dll", "empty-segment")]
    [InlineData("Dep.dll:hidden", "drive-or-alternate-stream")]
    [InlineData("Dep.dll.", "windows-alias")]
    [InlineData("Dep.dll ", "windows-alias")]
    [InlineData("CON.dll", "reserved-name")]
    [InlineData("COM¹.dll", "reserved-name")]
    [InlineData("bad<name>.dll", "invalid-character")]
    public void UnsafeRelativePathsAreRefused(string path, string reason)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        var ex = Assert.Throws<PathRejectedException>(() => VerifiedFileReader.ValidateRelative(path));
        Assert.Equal(reason, ex.Reason);
    }

    [SkippableFact]
    public void PlainRelativePathsAreAccepted()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        string[] segments = VerifiedFileReader.ValidateRelative("sub/Dep.dll");
        Assert.Equal(new[] { "sub", "Dep.dll" }, segments);
    }

    [SkippableFact]
    public void ReadsARegularFileAndReportsItsResolvedLocation()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        using var temp = new TempRoot();
        Directory.CreateDirectory(System.IO.Path.Combine(temp.Path, "sub"));
        File.WriteAllBytes(System.IO.Path.Combine(temp.Path, "sub", "Dep.dll"), [1, 2, 3]);

        using var verified = VerifiedFileReader.Open(temp.Path, "sub\\Dep.dll", 1024);

        Assert.Equal(new byte[] { 1, 2, 3 }, verified.Bytes);
        Assert.EndsWith("sub\\Dep.dll", verified.FinalPath, StringComparison.OrdinalIgnoreCase);
    }

    [SkippableFact]
    public void MissingFileIsRefusedWithItsSegment()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        using var temp = new TempRoot();
        var ex = Assert.Throws<PathRejectedException>(() => VerifiedFileReader.Open(temp.Path, "Missing.dll", 1024));
        Assert.Equal("not-found:Missing.dll", ex.Reason);
    }

    [SkippableFact]
    public void SymbolicLinkToAFileIsRefused()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        using var temp = new TempRoot();
        string real = System.IO.Path.Combine(temp.Path, "Real.dll");
        File.WriteAllBytes(real, [9]);
        File.CreateSymbolicLink(System.IO.Path.Combine(temp.Path, "Link.dll"), real);

        var ex = Assert.Throws<PathRejectedException>(() => VerifiedFileReader.Open(temp.Path, "Link.dll", 1024));
        Assert.Equal("reparse-point:Link.dll", ex.Reason);
    }

    [SkippableFact]
    public void JunctionInsideThePathIsRefused()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        using var temp = new TempRoot();
        string target = System.IO.Path.Combine(temp.Path, "target");
        Directory.CreateDirectory(target);
        File.WriteAllBytes(System.IO.Path.Combine(target, "Dep.dll"), [7]);
        RunCmd($"mklink /J \"{System.IO.Path.Combine(temp.Path, "link")}\" \"{target}\"");

        var ex = Assert.Throws<PathRejectedException>(() => VerifiedFileReader.Open(temp.Path, "link\\Dep.dll", 1024));
        Assert.Equal("reparse-point:link", ex.Reason);
        using var root = new VerifiedFileReader.Folder(temp.Path);
        Assert.Contains("link", root.List(""));
        Assert.Equal("reparse-point:link", Assert.Throws<PathRejectedException>(() => root.List("link")).Reason);
        Assert.Equal("reparse-point:link", Assert.Throws<PathRejectedException>(() => root.Kind("link")).Reason);
    }

    [SkippableFact]
    public void JunctionAsTheRootIsRefused()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        using var temp = new TempRoot();
        string target = System.IO.Path.Combine(temp.Path, "target");
        Directory.CreateDirectory(target);
        File.WriteAllBytes(System.IO.Path.Combine(target, "Dep.dll"), [7]);
        string rootLink = System.IO.Path.Combine(temp.Path, "root-link");
        RunCmd($"mklink /J \"{rootLink}\" \"{target}\"");

        var ex = Assert.Throws<PathRejectedException>(() => VerifiedFileReader.Open(rootLink, "Dep.dll", 1024));
        Assert.Equal("reparse-point:root", ex.Reason);
        Assert.Equal("reparse-point:root-link",
            Assert.Throws<PathRejectedException>(() => new VerifiedFileReader.Folder(System.IO.Path.Combine(rootLink, "sub"))).Reason);
    }

    [SkippableFact]
    public void OversizedFileIsRefused()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        using var temp = new TempRoot();
        File.WriteAllBytes(System.IO.Path.Combine(temp.Path, "Big.dll"), new byte[5]);

        var ex = Assert.Throws<PathRejectedException>(() => VerifiedFileReader.Open(temp.Path, "Big.dll", 2));
        Assert.Equal("too-large", ex.Reason);
    }

    [SkippableFact]
    public void DirectoryCannotBeReplacedWhileTheCaptureIsHeld()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        using var temp = new TempRoot();
        string sub = System.IO.Path.Combine(temp.Path, "sub");
        string moved = System.IO.Path.Combine(temp.Path, "sub-moved");
        Directory.CreateDirectory(sub);
        File.WriteAllBytes(System.IO.Path.Combine(sub, "Dep.dll"), [4, 5, 6]);

        using (var verified = VerifiedFileReader.Open(temp.Path, "sub\\Dep.dll", 1024))
        {
            // The component handles are open without FILE_SHARE_DELETE, so the directory cannot be renamed away.
            Assert.ThrowsAny<IOException>(() => Directory.Move(sub, moved));
            Assert.True(Directory.Exists(sub));
            Assert.Equal(new byte[] { 4, 5, 6 }, verified.Bytes);
        }

        // Once the capture is released, the same rename succeeds.
        Directory.Move(sub, moved);
        Assert.True(Directory.Exists(moved));
    }

    [SkippableFact]
    public void FolderSessionKeepsTheOriginalRootBetweenListingAndReading()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "Windows only");
        using var temp = new TempRoot();
        string original = System.IO.Path.Combine(temp.Path, "original");
        string moved = System.IO.Path.Combine(temp.Path, "moved");
        Directory.CreateDirectory(original);
        File.WriteAllBytes(System.IO.Path.Combine(original, "Dep.dll"), [4, 5, 6]);

        using (var folder = new VerifiedFileReader.Folder(original))
        {
            Assert.Equal(new[] { "Dep.dll" }, folder.List(""));
            Assert.ThrowsAny<IOException>(() => Directory.Move(original, moved));
            using var verified = folder.Open("Dep.dll", 1024);
            Assert.Equal(new byte[] { 4, 5, 6 }, verified.Bytes);
        }

        Directory.Move(original, moved);
        Assert.True(Directory.Exists(moved));
    }

    private static void RunCmd(string arguments)
    {
        var psi = new ProcessStartInfo("cmd.exe", "/c " + arguments)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using Process process = Process.Start(psi)!;
        process.StandardOutput.ReadToEnd();
        process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }
}
