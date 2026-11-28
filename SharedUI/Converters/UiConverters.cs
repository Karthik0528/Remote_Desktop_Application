using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using Shared.Enums;

namespace RemoteDesktop.Wpf.Converters;

internal static class SemanticBrushes
{
    public static readonly SolidColorBrush Success = Freeze("#3FB950");
    public static readonly SolidColorBrush Accent = Freeze("#2F81F7");
    public static readonly SolidColorBrush Warning = Freeze("#D29922");
    public static readonly SolidColorBrush Danger = Freeze("#F85149");
    public static readonly SolidColorBrush Muted = Freeze("#6E7681");

    private static SolidColorBrush Freeze(string hex)
    {
        var brush = (SolidColorBrush)new BrushConverter().ConvertFromString(hex)!;
        brush.Freeze();
        return brush;
    }
}

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var flag = value is bool b && b;
        if (string.Equals(parameter?.ToString(), "Invert", StringComparison.OrdinalIgnoreCase))
        {
            flag = !flag;
        }

        return flag ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var visible = value is Visibility v && v == Visibility.Visible;
        if (string.Equals(parameter?.ToString(), "Invert", StringComparison.OrdinalIgnoreCase))
        {
            visible = !visible;
        }

        return visible;
    }
}

public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var hasValue = value is not null && (value is not string s || !string.IsNullOrWhiteSpace(s));
        if (string.Equals(parameter?.ToString(), "Invert", StringComparison.OrdinalIgnoreCase))
        {
            hasValue = !hasValue;
        }

        return hasValue ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class CountToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        var hasItems = value is int count && count > 0;
        if (string.Equals(parameter?.ToString(), "Invert", StringComparison.OrdinalIgnoreCase))
        {
            hasItems = !hasItems;
        }

        return hasItems ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is bool b ? !b : true;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is bool b ? !b : false;
}

public sealed class EqualityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        string.Equals(value?.ToString(), parameter?.ToString(), StringComparison.OrdinalIgnoreCase);

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is bool isTrue && isTrue && parameter is not null)
        {
            if (targetType.IsEnum && Enum.TryParse(targetType, parameter.ToString(), true, out var parsed))
            {
                return parsed;
            }

            return parameter.ToString() ?? Binding.DoNothing;
        }

        return Binding.DoNothing;
    }
}

public sealed class EqualityToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        string.Equals(value?.ToString(), parameter?.ToString(), StringComparison.OrdinalIgnoreCase)
            ? Visibility.Visible
            : Visibility.Collapsed;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class ConnectionStatusToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is ConnectionStatus status
            ? status switch
            {
                ConnectionStatus.Connected => SemanticBrushes.Success,
                ConnectionStatus.Ready => SemanticBrushes.Accent,
                ConnectionStatus.Validating or ConnectionStatus.Connecting or ConnectionStatus.Reconnecting or ConnectionStatus.AwaitingApproval => SemanticBrushes.Warning,
                ConnectionStatus.Rejected or ConnectionStatus.Terminated or ConnectionStatus.Error => SemanticBrushes.Danger,
                _ => SemanticBrushes.Muted
            }
            : SemanticBrushes.Muted;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class PermissionToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is RemoteControlPermission permission
            ? permission switch
            {
                RemoteControlPermission.Granted => SemanticBrushes.Success,
                RemoteControlPermission.ViewOnly => SemanticBrushes.Accent,
                RemoteControlPermission.Requested => SemanticBrushes.Warning,
                RemoteControlPermission.Revoked => SemanticBrushes.Danger,
                _ => SemanticBrushes.Muted
            }
            : SemanticBrushes.Muted;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class DeviceOnlineStatusToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is DeviceOnlineStatus status
            ? status switch
            {
                DeviceOnlineStatus.Online => SemanticBrushes.Success,
                DeviceOnlineStatus.InSession => SemanticBrushes.Accent,
                DeviceOnlineStatus.Busy => SemanticBrushes.Warning,
                _ => SemanticBrushes.Muted
            }
            : SemanticBrushes.Muted;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class DeviceTrustStateToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is DeviceTrustState state
            ? state switch
            {
                DeviceTrustState.Trusted => SemanticBrushes.Success,
                DeviceTrustState.PendingVerification => SemanticBrushes.Warning,
                DeviceTrustState.Revoked or DeviceTrustState.Expired => SemanticBrushes.Danger,
                _ => SemanticBrushes.Muted
            }
            : SemanticBrushes.Muted;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class DiagnosticStatusToBrushConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        value is DiagnosticCheckStatus status
            ? status switch
            {
                DiagnosticCheckStatus.Passed => SemanticBrushes.Success,
                DiagnosticCheckStatus.Warning => SemanticBrushes.Danger,
                DiagnosticCheckStatus.Pending => SemanticBrushes.Warning,
                DiagnosticCheckStatus.NotConfigured => SemanticBrushes.Accent,
                _ => SemanticBrushes.Muted
            }
            : SemanticBrushes.Muted;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}

public sealed class QualityPresetToLabelConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        if (value is not QualityPreset preset)
        {
            return value?.ToString() ?? string.Empty;
        }

        return preset switch
        {
            QualityPreset.LowLatency => "Low Latency (60 FPS)",
            QualityPreset.Balanced => "Balanced (30 FPS)",
            QualityPreset.HighQuality => "High Quality (Crisp Text)",
            QualityPreset.Custom => "Custom",
            _ => preset.ToString()
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        Binding.DoNothing;
}
