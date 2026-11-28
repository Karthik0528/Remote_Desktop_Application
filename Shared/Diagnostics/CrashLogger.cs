using System.IO;

namespace Shared.Diagnostics;

/// <summary>
/// Writes unhandled startup and runtime exceptions to stderr and a local log file for diagnostics.
/// </summary>
public static class CrashLogger
{
    public static string LogException(string appName, Exception? exception, string source)
    {
        var timestamp = DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss.fff zzz");
        var message = $"[{timestamp}] [{appName}] Unhandled exception ({source}):{Environment.NewLine}{exception}{Environment.NewLine}";

        try
        {
            Console.Error.WriteLine(message);
        }
        catch
        {
            // Ignore console errors in GUI subsystem without an attached console.
        }

        try
        {
            var logDirectory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "RemoteDesktop",
                "logs");
            Directory.CreateDirectory(logDirectory);
            var logFile = Path.Combine(logDirectory, $"{appName.ToLowerInvariant()}-errors.log");
            File.AppendAllText(logFile, message + Environment.NewLine);
            return logFile;
        }
        catch
        {
            return string.Empty;
        }
    }
}
