namespace SuperDucky.Host.Tests;

/// <summary>A fresh directory under the user's temp folder, removed on dispose when nothing is held open.</summary>
internal sealed class TempRoot : IDisposable
{
    public TempRoot()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "sd-host-tests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path);
    }

    public string Path { get; }

    public void Dispose()
    {
        try
        {
            Directory.Delete(Path, recursive: true);
        }
        catch (IOException)
        {
            // A verified capture may still hold a handle; the directory is left for the OS temp cleanup.
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
