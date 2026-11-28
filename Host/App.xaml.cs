using System.Windows;
using System.Windows.Threading;
using Shared.Diagnostics;

namespace Host;

/// <summary>
/// Interaction logic for App.xaml
/// </summary>
public partial class App : Application
{
    public App()
    {
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
    }

    private static void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        CrashLogger.LogException("Host", e.ExceptionObject as Exception, "AppDomain.UnhandledException");
    }

    private static void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        var logPath = CrashLogger.LogException("Host", e.Exception, "Application.DispatcherUnhandledException");
        var details = string.IsNullOrEmpty(logPath)
            ? e.Exception.Message
            : $"{e.Exception.Message}{Environment.NewLine}{Environment.NewLine}Details logged to:{Environment.NewLine}{logPath}";
        MessageBox.Show(
            $"RemoteDesktop Host encountered a startup or runtime error:{Environment.NewLine}{Environment.NewLine}{details}",
            "RemoteDesktop Host Error",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        CrashLogger.LogException("Host", e.Exception, "TaskScheduler.UnobservedTaskException");
    }
}
