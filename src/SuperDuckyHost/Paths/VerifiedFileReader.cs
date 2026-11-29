using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SuperDucky.Host.Native;

namespace SuperDucky.Host.Paths;

/// <summary>Raised when a capture target is refused. <see cref="Reason"/> is a stable code.</summary>
public sealed class PathRejectedException : Exception
{
    public PathRejectedException(string reason) : base(reason)
    {
        Reason = reason;
    }

    public string Reason { get; }
}

/// <summary>
/// Reads one file under a snapshot root using handles, not repeated path lookups. Every directory on the way is
/// opened and kept open without FILE_SHARE_DELETE, so no component can be renamed, deleted or replaced while the
/// capture is held. Reparse points (symbolic links, junctions) are refused at every level, and the final path of
/// the file handle must match the expected location before any byte is read.
/// </summary>
[SupportedOSPlatform("windows")]
public static class VerifiedFileReader
{
    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        "COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³", "CONIN$", "CONOUT$",
    };

    /// <summary>A verified file with its bytes. Dispose releases the held directory and file handles.</summary>
    public sealed class Verified : IDisposable
    {
        private readonly List<IntPtr> _handles;

        internal Verified(byte[] bytes, string finalPath, List<IntPtr> handles)
        {
            Bytes = bytes;
            FinalPath = finalPath;
            _handles = handles;
        }

        public byte[] Bytes { get; }

        /// <summary>The resolved location of the file, without the extended-length prefix.</summary>
        public string FinalPath { get; }

        internal void TransferHandlesTo(List<IntPtr> destination)
        {
            destination.AddRange(_handles);
            _handles.Clear();
        }

        public void Dispose()
        {
            CloseAll(_handles);
            _handles.Clear();
        }
    }

    public sealed class Folder : IDisposable
    {
        private readonly List<IntPtr> _handles = [];
        private readonly IntPtr _root;
        private readonly string _finalPath;

        public Folder(string root)
        {
            try
            {
                _root = OpenRoot(root, _handles);
                _finalPath = FinalPath(_root).TrimEnd('\\');
            }
            catch
            {
                CloseAll(_handles);
                throw;
            }
        }

        public byte[] Read(string relativePath, long maxBytes, bool retain)
        {
            using var file = Open(relativePath, maxBytes);
            if (retain) file.TransferHandlesTo(_handles);
            return file.Bytes;
        }

        public Verified Open(string relativePath, long maxBytes)
        {
            var handles = new List<IntPtr>();
            try
            {
                IntPtr file = OpenPath(_root, _finalPath, ValidateRelative(relativePath), handles, readOnly: true);
                if (IsDirectory(file)) throw new PathRejectedException("is-directory");
                return new Verified(ReadAll(file, maxBytes), StripPrefix(FinalPath(file)), handles);
            }
            catch
            {
                CloseAll(handles);
                throw;
            }
        }

        public (string Sha256, long Length) Digest(string relativePath, long maxBytes, bool retain = false)
        {
            var handles = new List<IntPtr>();
            try
            {
                IntPtr handle = OpenPath(_root, _finalPath, ValidateRelative(relativePath), handles, readOnly: true);
                if (IsDirectory(handle)) throw new PathRejectedException("is-directory");
                using var stream = OpenStream(handle, maxBytes);
                long length = stream.Length;
                string hash = Convert.ToHexStringLower(SHA256.HashData(stream));
                if (stream.Position != length) throw new PathRejectedException("size-changed");
                if (retain)
                {
                    _handles.AddRange(handles);
                    handles.Clear();
                }
                return (hash, length);
            }
            finally
            {
                CloseAll(handles);
            }
        }

        public string Kind(string relativePath)
        {
            if (relativePath.Length == 0) return "directory";
            var handles = new List<IntPtr>();
            try
            {
                return IsDirectory(OpenPath(_root, _finalPath, ValidateRelative(relativePath), handles)) ? "directory" : "file";
            }
            finally
            {
                CloseAll(handles);
            }
        }

        public string[] List(string relativePath)
        {
            var handles = new List<IntPtr>();
            try
            {
                IntPtr directory = relativePath.Length == 0
                    ? _root
                    : OpenPath(_root, _finalPath, ValidateRelative(relativePath), handles, list: true);
                return ListEntries(directory);
            }
            finally
            {
                CloseAll(handles);
            }
        }

        public void Dispose()
        {
            CloseAll(_handles);
            _handles.Clear();
        }
    }

    /// <summary>Validates a relative path. Throws <see cref="PathRejectedException"/> for any unsafe form.</summary>
    public static string[] ValidateRelative(string? relativePath)
    {
        if (string.IsNullOrEmpty(relativePath))
        {
            throw new PathRejectedException("empty");
        }

        if (relativePath.StartsWith('\\') || relativePath.StartsWith('/') || Path.IsPathRooted(relativePath))
        {
            throw new PathRejectedException("rooted");
        }

        if (relativePath.Contains(':'))
        {
            throw new PathRejectedException("drive-or-alternate-stream");
        }

        string[] segments = relativePath.Split(['\\', '/']);
        foreach (string segment in segments)
        {
            if (segment.Length == 0)
            {
                throw new PathRejectedException("empty-segment");
            }

            if (segment == "." || segment == "..")
            {
                throw new PathRejectedException("traversal");
            }

            if (segment.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            {
                throw new PathRejectedException("invalid-character");
            }

            // Windows strips trailing dots and spaces, so "Dep.dll." would name "Dep.dll".
            if (segment.EndsWith('.') || segment.EndsWith(' '))
            {
                throw new PathRejectedException("windows-alias");
            }

            string stem = segment.Split('.')[0].TrimEnd(' ');
            if (ReservedNames.Contains(stem))
            {
                throw new PathRejectedException("reserved-name");
            }
        }

        return segments;
    }

    /// <summary>Opens and reads <paramref name="relativePath"/> under <paramref name="root"/>.</summary>
    public static Verified Open(string root, string relativePath, long maxBytes)
    {
        string[] segments = ValidateRelative(relativePath);
        var handles = new List<IntPtr>();
        try
        {
            IntPtr file = OpenPath(root, segments, handles, readOnly: true);
            if (IsDirectory(file)) throw new PathRejectedException("is-directory");
            return new Verified(ReadAll(file, maxBytes), StripPrefix(FinalPath(file)), handles);
        }
        catch
        {
            CloseAll(handles);
            throw;
        }
    }

    private static void CloseAll(List<IntPtr> handles)
    {
        for (int i = handles.Count - 1; i >= 0; i--) Win32.CloseHandle(handles[i]);
    }

    private static IntPtr OpenRoot(string root, List<IntPtr> handles)
    {
        // The DOS drive root anchors the traversal. Drive-relative, device namespace and network roots are refused.
        if (root.Length < 3 || !char.IsAsciiLetter(root[0]) || root[1] != ':' || root[2] != '\\')
        {
            throw new PathRejectedException("root-not-local-drive");
        }

        string tail = root[3..].TrimEnd('\\');
        string[] rootSegments = tail.Length == 0 ? [] : ValidateRelative(tail);
        IntPtr current = Win32.CreateFileW(root[..3], Win32.FILE_READ_ATTRIBUTES | Win32.FILE_READ_DATA,
            Win32.FILE_SHARE_READ | Win32.FILE_SHARE_WRITE, IntPtr.Zero, Win32.OPEN_EXISTING,
            Win32.FILE_FLAG_BACKUP_SEMANTICS | Win32.FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (current == Win32.INVALID_HANDLE_VALUE) throw OpenError((uint)Marshal.GetLastWin32Error(), "volume");
        handles.Add(current);
        CheckType(current, "volume", directory: true);
        string expected = FinalPath(current).TrimEnd('\\');
        if (!string.Equals(StripPrefix(expected), root[..2], StringComparison.OrdinalIgnoreCase))
        {
            throw new PathRejectedException("alias-or-redirect");
        }

        return rootSegments.Length == 0 ? current : OpenPath(current, expected, rootSegments, handles, list: true, root: true);
    }

    private static IntPtr OpenPath(string root, string[] segments, List<IntPtr> handles, bool readOnly)
    {
        IntPtr anchor = OpenRoot(root, handles);
        return OpenPath(anchor, FinalPath(anchor).TrimEnd('\\'), segments, handles, readOnly: readOnly);
    }

    private static IntPtr OpenPath(IntPtr current, string expected, string[] segments, List<IntPtr> handles,
        bool readOnly = false, bool list = false, bool root = false)
    {
        for (int i = 0; i < segments.Length; i++)
        {
            string name = segments[i];
            bool last = i == segments.Length - 1;
            current = OpenChild(current, name, last && readOnly);
            handles.Add(current);
            CheckType(current, last && root ? "root" : name, !last || list);
            expected += "\\" + name;
            if (!string.Equals(FinalPath(current), expected, StringComparison.OrdinalIgnoreCase))
            {
                throw new PathRejectedException("alias-or-redirect");
            }
        }
        return current;
    }

    private static IntPtr OpenChild(IntPtr parent, string name, bool readOnly)
    {
        if (name.Length > 255) throw new PathRejectedException("invalid-character");
        IntPtr text = Marshal.StringToHGlobalUni(name);
        IntPtr unicode = Marshal.AllocHGlobal(Marshal.SizeOf<Win32.UNICODE_STRING>());
        try
        {
            ushort length = (ushort)(name.Length * sizeof(char));
            Marshal.StructureToPtr(new Win32.UNICODE_STRING { Buffer = text, Length = length, MaximumLength = (ushort)(length + 2) }, unicode, false);
            var attributes = new Win32.OBJECT_ATTRIBUTES
            {
                Length = Marshal.SizeOf<Win32.OBJECT_ATTRIBUTES>(),
                RootDirectory = parent,
                ObjectName = unicode,
                Attributes = Win32.OBJ_CASE_INSENSITIVE | Win32.OBJ_DONT_REPARSE,
            };
            uint share = readOnly ? Win32.FILE_SHARE_READ : Win32.FILE_SHARE_READ | Win32.FILE_SHARE_WRITE;
            // Data/list access participates in share checks, unlike an attributes-only open.
            const uint access = Win32.SYNCHRONIZE | Win32.FILE_READ_ATTRIBUTES | Win32.FILE_READ_DATA;
            int status = Win32.NtCreateFile(out IntPtr handle, access, ref attributes, out _, IntPtr.Zero, 0, share,
                Win32.FILE_OPEN, Win32.FILE_SYNCHRONOUS_IO_NONALERT | Win32.FILE_OPEN_REPARSE_POINT, IntPtr.Zero, 0);
            if (status < 0) throw OpenError(Win32.RtlNtStatusToDosError(status), name);
            return handle;
        }
        finally
        {
            Marshal.FreeHGlobal(unicode);
            Marshal.FreeHGlobal(text);
        }
    }

    private static PathRejectedException OpenError(uint error, string segment) => new(error switch
    {
        2 or 3 => "not-found:" + segment,
        1920 or 4390 or 4393 or 4394 or 4395 or 741 => "reparse-point:" + segment,
        _ => $"open-failed:{error}",
    });

    private static void CheckType(IntPtr handle, string segment, bool directory)
    {
        if (!Win32.GetFileInformationByHandle(handle, out Win32.BY_HANDLE_FILE_INFORMATION info))
        {
            throw new PathRejectedException("info-failed:" + segment);
        }

        if ((info.dwFileAttributes & Win32.FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            throw new PathRejectedException("reparse-point:" + segment);
        }
        if (Win32.GetFileType(handle) != 1) throw new PathRejectedException("unexpected-file-type:" + segment);
        bool isDirectory = (info.dwFileAttributes & Win32.FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (directory && !isDirectory) throw new PathRejectedException("not-a-directory:" + segment);
        if (!isDirectory && info.nNumberOfLinks != 1) throw new PathRejectedException("multiple-hard-links:" + segment);
    }

    private static string[] ListEntries(IntPtr directory)
    {
        const int bufferSize = 64 * 1024;
        const int fileFullDirectoryInfo = 14;
        const int fileFullDirectoryRestartInfo = 15;
        const int nameLengthOffset = 60;
        const int nameOffset = 68;
        const int maxEntries = 8192;
        IntPtr buffer = Marshal.AllocHGlobal(bufferSize);
        var names = new List<string>();
        try
        {
            int infoClass = fileFullDirectoryRestartInfo;
            while (Win32.GetFileInformationByHandleEx(directory, infoClass, buffer, bufferSize))
            {
                infoClass = fileFullDirectoryInfo;
                int offset = 0;
                while (true)
                {
                    int next = Marshal.ReadInt32(buffer, offset);
                    int nameBytes = Marshal.ReadInt32(buffer, offset + nameLengthOffset);
                    if (nameBytes <= 0 || nameBytes % 2 != 0 || nameBytes > bufferSize - offset - nameOffset)
                        throw new PathRejectedException("invalid-directory-entry");
                    string name = Marshal.PtrToStringUni(buffer + offset + nameOffset, nameBytes / 2)!;
                    if (name is not ("." or "..")) names.Add(name);
                    if (names.Count > maxEntries) throw new PathRejectedException("too-many-directory-entries");
                    if (next == 0) break;
                    if (next < nameOffset + nameBytes || next > bufferSize - offset - nameOffset)
                        throw new PathRejectedException("invalid-directory-entry");
                    offset += next;
                }
            }
            int error = Marshal.GetLastWin32Error();
            if (error != 18) throw new PathRejectedException($"list-failed:{error}");
            names.Sort(StringComparer.Ordinal);
            return [.. names];
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static bool IsDirectory(IntPtr handle)
    {
        if (!Win32.GetFileInformationByHandle(handle, out Win32.BY_HANDLE_FILE_INFORMATION info))
            throw new PathRejectedException("info-failed");
        return (info.dwFileAttributes & Win32.FILE_ATTRIBUTE_DIRECTORY) != 0;
    }

    private static string FinalPath(IntPtr handle)
    {
        var sb = new StringBuilder(512);
        uint length = Win32.GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
        if (length >= sb.Capacity && length <= 32768)
        {
            sb.EnsureCapacity((int)length);
            length = Win32.GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
        }
        if (length == 0 || length >= sb.Capacity)
        {
            throw new PathRejectedException("final-path-failed");
        }

        return sb.ToString();
    }

    private static string StripPrefix(string path) =>
        path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;

    private static FileStream OpenStream(IntPtr fileHandle, long maxBytes)
    {
        var stream = new FileStream(new SafeFileHandle(fileHandle, ownsHandle: false), FileAccess.Read);
        try
        {
            if (stream.Length > maxBytes) throw new PathRejectedException("too-large");
            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    private static byte[] ReadAll(IntPtr fileHandle, long maxBytes)
    {
        using var stream = OpenStream(fileHandle, maxBytes);
        var bytes = new byte[stream.Length];
        int offset = 0;
        while (offset < bytes.Length)
        {
            int read = stream.Read(bytes, offset, bytes.Length - offset);
            if (read == 0)
            {
                throw new PathRejectedException("size-changed");
            }

            offset += read;
        }

        return bytes;
    }
}
