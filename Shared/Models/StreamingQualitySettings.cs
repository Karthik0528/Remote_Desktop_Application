using Shared.Enums;
using Shared.Mvvm;

namespace Shared.Models;

/// <summary>
/// Represents configurable video encoding and frame-rate parameters for screen sharing.
/// </summary>
public sealed class StreamingQualitySettings : ObservableObject
{
    private QualityPreset _preset = QualityPreset.Balanced;
    private int _targetFps = 30;
    private int _resolutionScalePercent = 100;
    private int _maxBitrateMbps = 8;

    public QualityPreset Preset
    {
        get => _preset;
        set
        {
            if (SetProperty(ref _preset, value) && value != QualityPreset.Custom)
            {
                ApplyPreset(value);
            }
        }
    }

    public int TargetFps
    {
        get => _targetFps;
        set
        {
            if (SetProperty(ref _targetFps, Math.Clamp(value, 10, 60)))
            {
                MarkCustomAndNotifySummary();
            }
        }
    }

    public int ResolutionScalePercent
    {
        get => _resolutionScalePercent;
        set
        {
            if (SetProperty(ref _resolutionScalePercent, Math.Clamp(value, 50, 100)))
            {
                MarkCustomAndNotifySummary();
            }
        }
    }

    public int MaxBitrateMbps
    {
        get => _maxBitrateMbps;
        set
        {
            if (SetProperty(ref _maxBitrateMbps, Math.Clamp(value, 1, 25)))
            {
                MarkCustomAndNotifySummary();
            }
        }
    }

    private void MarkCustomAndNotifySummary()
    {
        if (_preset != QualityPreset.Custom)
        {
            _preset = QualityPreset.Custom;
            OnPropertyChanged(nameof(Preset));
        }

        OnPropertyChanged(nameof(Summary));
    }

    public string Summary => $"{TargetFps} FPS • {ResolutionScalePercent}% Scale • {MaxBitrateMbps} Mbps";

    public void ApplyPreset(QualityPreset preset)
    {
        switch (preset)
        {
            case QualityPreset.LowLatency:
                _targetFps = 60;
                _resolutionScalePercent = 75;
                _maxBitrateMbps = 6;
                break;
            case QualityPreset.Balanced:
                _targetFps = 30;
                _resolutionScalePercent = 100;
                _maxBitrateMbps = 8;
                break;
            case QualityPreset.HighQuality:
                _targetFps = 30;
                _resolutionScalePercent = 100;
                _maxBitrateMbps = 15;
                break;
            case QualityPreset.Custom:
                return;
        }

        OnPropertyChanged(nameof(TargetFps));
        OnPropertyChanged(nameof(ResolutionScalePercent));
        OnPropertyChanged(nameof(MaxBitrateMbps));
        OnPropertyChanged(nameof(Summary));
    }

    public static StreamingQualitySettings FromPreset(QualityPreset preset)
    {
        var settings = new StreamingQualitySettings();
        settings.Preset = preset;
        return settings;
    }
}
