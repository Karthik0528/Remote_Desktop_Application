using Shared.Enums;
using Shared.Models;
using Shared.Mvvm;

namespace Tests;

public class SharedModelsTests
{
    [Fact]
    public void GenerateFormattedId_ProducesValidNineDigitPattern()
    {
        var id = SessionIdHelper.GenerateFormattedId();

        Assert.Matches(@"^\d{3}-\d{3}-\d{3}$", id);
        Assert.True(SessionIdHelper.IsValid(id));
    }

    [Theory]
    [InlineData("123456789", "123-456-789", true)]
    [InlineData("123-456-789", "123-456-789", true)]
    [InlineData("123 456 789", "123-456-789", true)]
    [InlineData("12345", "12345", false)]
    [InlineData("123-abc-789", "123-abc-789", false)]
    [InlineData("", "", false)]
    public void SessionIdHelper_ValidatesAndFormatsAsExpected(string input, string expectedFormatted, bool expectedValid)
    {
        Assert.Equal(expectedValid, SessionIdHelper.IsValid(input));
        Assert.Equal(expectedFormatted, SessionIdHelper.Format(input));
    }

    [Fact]
    public void StreamingQualitySettings_ApplyingPresetUpdatesParameters()
    {
        var settings = StreamingQualitySettings.FromPreset(QualityPreset.LowLatency);

        Assert.Equal(60, settings.TargetFps);
        Assert.Equal(75, settings.ResolutionScalePercent);
        Assert.Equal(6, settings.MaxBitrateMbps);
    }

    [Fact]
    public void StreamingQualitySettings_ManualEditSwitchesPresetToCustom()
    {
        var settings = StreamingQualitySettings.FromPreset(QualityPreset.Balanced);

        settings.MaxBitrateMbps = 20;

        Assert.Equal(QualityPreset.Custom, settings.Preset);
        Assert.Equal(20, settings.MaxBitrateMbps);
    }

    [Fact]
    public void RelayCommand_RespectsCanExecuteAndRaisesNotification()
    {
        var canRun = false;
        var executed = false;
        var raised = false;
        var command = new RelayCommand(() => executed = true, () => canRun);
        command.CanExecuteChanged += (_, _) => raised = true;

        Assert.False(command.CanExecute(null));

        canRun = true;
        command.RaiseCanExecuteChanged();

        Assert.True(raised);
        Assert.True(command.CanExecute(null));

        command.Execute(null);
        Assert.True(executed);
    }
}
