using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SuperDucky.Host.Native;

namespace SuperDucky.Host.Isolation;

public enum IsolatedOutcome
{
    /// <summary>The child exited with code 0 before the deadline.</summary>
    Completed,

    /// <summary>The deadline passed; the job was terminated.</summary>
    Timeout,

    /// <summary>The caller cancelled; the job was terminated.</summary>
    Cancelled,

    /// <summary>The child reached its process memory limit and exited with an error.</summary>
    MemoryLimit,

    /// <summary>The child exited with a non-zero code before finishing.</summary>
    EarlyExit,

    /// <summary>Isolation could not be established, so the child was never started or was stopped at once.</summary>
    SetupFailed,
}

/// <summary>Raised when a step that must succeed before the Scanner starts fails.</summary>
public sealed class IsolationSetupException : Exception
{
    public IsolationSetupException(string message) : base(message)
    {
    }
}

public sealed record IsolatedRunOptions(
    string ExecutablePath,
    string Arguments,
    string WorkingDirectory,
    TimeSpan Deadline,
    ulong ProcessMemoryLimitBytes);

public sealed record IsolatedRunResult(
    IsolatedOutcome Outcome,
    int? ExitCode,
    byte[] Stdout,
    string Stderr,
    ulong PeakProcessMemoryBytes,
    string? Detail);

/// <summary>
/// Runs one child under a restricted token: the host's token with every privilege except SeChangeNotify removed
/// (DISABLE_MAX_PRIVILEGE). The child is not an AppContainer, so it keeps the user's file and network access; the
/// isolation is the restricted token, a scrubbed environment, only the three pipe handles inherited, no child
/// processes allowed, and a job with memory, process count, deadline and cancellation limits.
/// </summary>
[SupportedOSPlatform("windows")]
public static class IsolatedProcess
{
    /// <summary>Upper bound for each captured stream. Excess output is read and discarded, so the child never blocks.</summary>
    public const int MaxCapturedBytes = 8 * 1024 * 1024;

    /// <summary>
    /// Exit code a child uses to report that it ran out of memory. The managed runtime caps its heap below a job's
    /// memory limit, so exhaustion shows up as this code rather than as the job notification.
    /// </summary>
    public const uint MemoryExhaustedExitCode = 12;

    private const uint CancelledExitCode = 0xC0000120;
    private const uint DeadlineExitCode = 0xC0000121;

    public static IsolatedRunResult Run(IsolatedRunOptions options, byte[] stdin, CancellationToken cancellation)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!File.Exists(options.ExecutablePath))
        {
            return Setup("executable missing: " + options.ExecutablePath);
        }

        var handles = new Handles();
        try
        {
            return RunCore(options, stdin, cancellation, handles);
        }
        catch (IsolationSetupException ex)
        {
            handles.TerminateJob();
            return Setup(ex.Message);
        }
        finally
        {
            handles.Release();
        }
    }

    private static IsolatedRunResult RunCore(IsolatedRunOptions options, byte[] stdin, CancellationToken cancellation, Handles h)
    {
        // Pipes: child-side ends are inheritable, parent-side ends are not.
        var sa = new Win32.SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf<Win32.SECURITY_ATTRIBUTES>(), bInheritHandle = true };
        if (!Win32.CreatePipe(out h.StdinRead, out h.StdinWrite, ref sa, 0)
            || !Win32.CreatePipe(out h.StdoutRead, out h.StdoutWrite, ref sa, 0)
            || !Win32.CreatePipe(out h.StderrRead, out h.StderrWrite, ref sa, 0))
        {
            throw Win32Failure("CreatePipe");
        }

        Win32.SetHandleInformation(h.StdinWrite, Win32.HANDLE_FLAG_INHERIT, 0);
        Win32.SetHandleInformation(h.StdoutRead, Win32.HANDLE_FLAG_INHERIT, 0);
        Win32.SetHandleInformation(h.StderrRead, Win32.HANDLE_FLAG_INHERIT, 0);

        // Restricted token: the host's own token with every privilege except SeChangeNotify removed. The child keeps the
        // user's identity and access; see the class summary for what that does and does not restrict.
        if (!Win32.OpenProcessToken(Win32.GetCurrentProcess(), Win32.TOKEN_ALL_ACCESS, out IntPtr hostToken))
        {
            throw Win32Failure("OpenProcessToken");
        }

        h.HostToken = hostToken;
        if (!Win32.CreateRestrictedToken(hostToken, Win32.DISABLE_MAX_PRIVILEGE, 0, IntPtr.Zero, 0, IntPtr.Zero, 0, IntPtr.Zero, out IntPtr restricted))
        {
            throw Win32Failure("CreateRestrictedToken");
        }

        h.Token = restricted;


        h.HandleList = Marshal.AllocHGlobal(IntPtr.Size * 3);
        Marshal.WriteIntPtr(h.HandleList, 0, h.StdinRead);
        Marshal.WriteIntPtr(h.HandleList, IntPtr.Size, h.StdoutWrite);
        Marshal.WriteIntPtr(h.HandleList, IntPtr.Size * 2, h.StderrWrite);

        IntPtr listSize = IntPtr.Zero;
        Win32.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref listSize);
        h.AttributeList = Marshal.AllocHGlobal(listSize);
        if (!Win32.InitializeProcThreadAttributeList(h.AttributeList, 1, 0, ref listSize))
        {
            throw Win32Failure("InitializeProcThreadAttributeList");
        }

        Update(h.AttributeList, Win32.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, h.HandleList, IntPtr.Size * 3);

        var siex = new Win32.STARTUPINFOEX();
        siex.StartupInfo.cb = Marshal.SizeOf<Win32.STARTUPINFOEX>();
        siex.StartupInfo.dwFlags = Win32.STARTF_USESTDHANDLES;
        siex.StartupInfo.hStdInput = h.StdinRead;
        siex.StartupInfo.hStdOutput = h.StdoutWrite;
        siex.StartupInfo.hStdError = h.StderrWrite;
        siex.lpAttributeList = h.AttributeList;

        // Scrubbed environment: the child sees only these variables. Measured on win01 (2026-11-28): without
        // USERPROFILE and LOCALAPPDATA an AppContainer launch failed with ERROR_ENVVAR_NOT_FOUND (203), and without
        // SystemRoot the child dies at DLL initialisation (0xC0000142). These values are the host's own; the restricted
        // token does not change the user profile or temp paths.
        string root = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
        string userProfile = Environment.GetEnvironmentVariable("USERPROFILE") ?? @"C:\Users\Default";
        string localAppData = Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? Path.Combine(userProfile, "AppData", "Local");
        string appData = Environment.GetEnvironmentVariable("APPDATA") ?? Path.Combine(userProfile, "AppData", "Roaming");
        string temp = Path.GetTempPath().TrimEnd('\\');
        // Diagnostic only: SUPERDUCKY_CHILD_HOST_TRACE=1 makes the child's .NET host write its load trace to stderr.
        string trace = Environment.GetEnvironmentVariable("SUPERDUCKY_CHILD_HOST_TRACE") == "1" ? "DOTNET_HOST_TRACE=1\0" : string.Empty;
        string block = $"SystemRoot={root}\0PATH={root}\\system32;{root}\0USERPROFILE={userProfile}\0LOCALAPPDATA={localAppData}\0APPDATA={appData}\0TEMP={temp}\0TMP={temp}\0{trace}\0";
        h.Environment = Marshal.StringToHGlobalUni(block);

        var command = new StringBuilder($"\"{options.ExecutablePath}\" {options.Arguments}");
        uint flags = Win32.EXTENDED_STARTUPINFO_PRESENT | Win32.CREATE_SUSPENDED | Win32.CREATE_NO_WINDOW | Win32.CREATE_UNICODE_ENVIRONMENT;
        if (!Win32.CreateProcessAsUserW(h.Token, options.ExecutablePath, command, IntPtr.Zero, IntPtr.Zero, true, flags, h.Environment, options.WorkingDirectory, ref siex, out Win32.PROCESS_INFORMATION pi))
        {
            throw Win32Failure("CreateProcessAsUserW (restricted token)");
        }

        h.Process = pi.hProcess;
        h.Thread = pi.hThread;

        // Child-side pipe ends belong to the child now; closing ours lets EOF reach the parent.
        Win32.CloseHandle(h.StdinRead);
        h.StdinRead = IntPtr.Zero;
        Win32.CloseHandle(h.StdoutWrite);
        h.StdoutWrite = IntPtr.Zero;
        Win32.CloseHandle(h.StderrWrite);
        h.StderrWrite = IntPtr.Zero;

        // Job first, while the child is still suspended, so no instruction runs outside it.
        h.Job = Win32.CreateJobObjectW(IntPtr.Zero, null);
        if (h.Job == IntPtr.Zero)
        {
            throw Win32Failure("CreateJobObjectW");
        }

        var limits = new Win32.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        limits.BasicLimitInformation.LimitFlags = Win32.JOB_OBJECT_LIMIT_ACTIVE_PROCESS | Win32.JOB_OBJECT_LIMIT_PROCESS_MEMORY | Win32.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        limits.ProcessMemoryLimit = (UIntPtr)options.ProcessMemoryLimitBytes;
        if (!Win32.SetInformationJobObject(h.Job, Win32.JobObjectExtendedLimitInformation, ref limits, (uint)Marshal.SizeOf<Win32.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()))
        {
            throw Win32Failure("SetInformationJobObject");
        }

        // Job notifications go to this port, so a memory-limit hit is seen even when the child handles it and exits normally.
        h.Port = Win32.CreateIoCompletionPort(Win32.INVALID_HANDLE_VALUE, IntPtr.Zero, UIntPtr.Zero, 1);
        if (h.Port == IntPtr.Zero)
        {
            throw Win32Failure("CreateIoCompletionPort");
        }

        var association = new Win32.JOBOBJECT_ASSOCIATE_COMPLETION_PORT { CompletionKey = IntPtr.Zero, CompletionPort = h.Port };
        if (!Win32.SetInformationJobObject(h.Job, Win32.JobObjectAssociateCompletionPortInformation, ref association, (uint)Marshal.SizeOf<Win32.JOBOBJECT_ASSOCIATE_COMPLETION_PORT>()))
        {
            throw Win32Failure("SetInformationJobObject (completion port)");
        }

        if (!Win32.AssignProcessToJobObject(h.Job, h.Process))
        {
            throw Win32Failure("AssignProcessToJobObject");
        }

        // A suspended child that never resumes would wait forever, so a failed resume ends the run.
        if (Win32.ResumeThread(h.Thread) == uint.MaxValue)
        {
            throw Win32Failure("ResumeThread");
        }

        // Each pipe end moves into a local before any task starts, so the tasks never read a handle field
        // that the caller has already cleared.
        var stdinStream = new FileStream(new SafeFileHandle(h.StdinWrite, ownsHandle: true), FileAccess.Write, 4096, false);
        h.StdinWrite = IntPtr.Zero;
        var stdoutStream = new FileStream(new SafeFileHandle(h.StdoutRead, ownsHandle: true), FileAccess.Read, 4096, false);
        h.StdoutRead = IntPtr.Zero;
        var stderrStream = new FileStream(new SafeFileHandle(h.StderrRead, ownsHandle: true), FileAccess.Read, 4096, false);
        h.StderrRead = IntPtr.Zero;

        // Feed the request, then close stdin so the Scanner sees end of input.
        var stdinTask = Task.Run(() =>
        {
            try
            {
                stdinStream.Write(stdin, 0, stdin.Length);
            }
            catch (IOException)
            {
                // The child exited before reading everything; its exit code tells the outcome.
            }
            finally
            {
                stdinStream.Dispose();
            }
        });

        var stdoutTask = Task.Run(() => ReadBounded(stdoutStream));
        var stderrTask = Task.Run(() => Encoding.UTF8.GetString(ReadBounded(stderrStream)));

        bool deadlineHit = false;
        bool cancelled = false;
        using (cancellation.Register(() =>
        {
            cancelled = true;
            Win32.TerminateJobObject(h.Job, CancelledExitCode);
        }))
        {
            uint wait = Win32.WaitForSingleObject(h.Process, (uint)Math.Clamp(options.Deadline.TotalMilliseconds, 1, Win32.INFINITE - 1));
            if (wait == Win32.WAIT_TIMEOUT)
            {
                deadlineHit = true;
                Win32.TerminateJobObject(h.Job, DeadlineExitCode);
            }

            Win32.WaitForSingleObject(h.Process, Win32.INFINITE);
        }

        Win32.GetExitCodeProcess(h.Process, out uint exitCode);
        var peak = QueryPeak(h.Job);
        bool memoryLimitNotified = DrainMemoryLimitNotifications(h.Port);

        stdinTask.Wait(TimeSpan.FromSeconds(5));
        byte[] stdout = stdoutTask.Wait(TimeSpan.FromSeconds(10)) ? stdoutTask.Result : Array.Empty<byte>();
        string stderr = stderrTask.Wait(TimeSpan.FromSeconds(10)) ? stderrTask.Result : string.Empty;

        IsolatedOutcome outcome;
        string? detail = null;
        if (cancelled)
        {
            outcome = IsolatedOutcome.Cancelled;
        }
        else if (deadlineHit)
        {
            outcome = IsolatedOutcome.Timeout;
        }
        else if (exitCode == 0)
        {
            outcome = IsolatedOutcome.Completed;
        }
        else if (memoryLimitNotified || exitCode == MemoryExhaustedExitCode)
        {
            outcome = IsolatedOutcome.MemoryLimit;
            detail = $"peak {peak} bytes against limit {options.ProcessMemoryLimitBytes}";
        }
        else
        {
            outcome = IsolatedOutcome.EarlyExit;
            detail = $"peak {peak} bytes against limit {options.ProcessMemoryLimitBytes}";
        }

        return new IsolatedRunResult(outcome, (int)exitCode, stdout, stderr, peak, detail);
    }

    private static void Update(IntPtr list, uint attribute, IntPtr value, int size)
    {
        if (!Win32.UpdateProcThreadAttribute(list, 0, new IntPtr(unchecked((int)attribute)), value, new IntPtr(size), IntPtr.Zero, IntPtr.Zero))
        {
            throw Win32Failure($"UpdateProcThreadAttribute 0x{attribute:X} cbSize={size} valuePtrNull={value == IntPtr.Zero}");
        }
    }

    /// <summary>Reads every queued job notification without waiting; true if the memory limit was reported.</summary>
    private static bool DrainMemoryLimitNotifications(IntPtr port)
    {
        bool reported = false;
        while (Win32.GetQueuedCompletionStatus(port, out uint message, out _, out _, 0))
        {
            if (message == Win32.JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT)
            {
                reported = true;
            }
        }

        return reported;
    }

    private static ulong QueryPeak(IntPtr job)
    {
        var info = new Win32.JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
        if (!Win32.QueryInformationJobObject(job, Win32.JobObjectExtendedLimitInformation, out info, (uint)Marshal.SizeOf<Win32.JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(), IntPtr.Zero))
        {
            return 0;
        }

        return (ulong)info.PeakProcessMemoryUsed;
    }

    private static byte[] ReadBounded(FileStream stream)
    {
        using (stream)
        using (var kept = new MemoryStream())
        {
            var buffer = new byte[16 * 1024];
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                int room = MaxCapturedBytes - (int)kept.Length;
                if (room > 0)
                {
                    kept.Write(buffer, 0, Math.Min(room, read));
                }
            }

            return kept.ToArray();
        }
    }

    private static IsolatedRunResult Setup(string detail) =>
        new(IsolatedOutcome.SetupFailed, null, Array.Empty<byte>(), string.Empty, 0, detail);

    private static IsolationSetupException Win32Failure(string step) =>
        new($"{step} failed: Win32 error {Marshal.GetLastWin32Error()}");

    /// <summary>Owns every native resource of one run so that each path releases what it created.</summary>
    private sealed class Handles
    {
        public IntPtr StdinRead, StdinWrite, StdoutRead, StdoutWrite, StderrRead, StderrWrite;
        public IntPtr HandleList, Environment, AttributeList;
        public IntPtr HostToken, Token, Port;
        public IntPtr Process, Thread, Job;

        public void TerminateJob()
        {
            if (Job != IntPtr.Zero)
            {
                Win32.TerminateJobObject(Job, DeadlineExitCode);
            }
        }

        public void Release()
        {
            TerminateJob();
            if (Process != IntPtr.Zero) Win32.CloseHandle(Process);
            if (Thread != IntPtr.Zero) Win32.CloseHandle(Thread);
            if (Job != IntPtr.Zero) Win32.CloseHandle(Job);
            Close(StdinRead); Close(StdinWrite); Close(StdoutRead); Close(StdoutWrite); Close(StderrRead); Close(StderrWrite);
            if (AttributeList != IntPtr.Zero)
            {
                Win32.DeleteProcThreadAttributeList(AttributeList);
                Marshal.FreeHGlobal(AttributeList);
            }

            Close(Port); Close(Token); Close(HostToken);
            Free(HandleList);
            if (Environment != IntPtr.Zero) Marshal.FreeHGlobal(Environment);
        }

        private static void Close(IntPtr handle)
        {
            if (handle != IntPtr.Zero) Win32.CloseHandle(handle);
        }

        private static void Free(IntPtr pointer)
        {
            if (pointer != IntPtr.Zero) Marshal.FreeHGlobal(pointer);
        }
    }
}
