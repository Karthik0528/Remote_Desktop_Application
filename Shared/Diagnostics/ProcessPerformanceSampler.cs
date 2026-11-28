using System.Diagnostics;

namespace Shared.Diagnostics;

public sealed record ProcessPerformanceSnapshot(
    double CpuPercent,
    double WorkingSetMb,
    double ManagedHeapMb);

/// <summary>
/// Measures real CPU utilization and memory consumption for the current desktop process.
/// </summary>
public sealed class ProcessPerformanceSampler
{
    private readonly Process _process = Process.GetCurrentProcess();
    private DateTime _lastSampleUtc = DateTime.UtcNow;
    private TimeSpan _lastProcessorTime;

    public ProcessPerformanceSampler()
    {
        _lastProcessorTime = _process.TotalProcessorTime;
    }

    public ProcessPerformanceSnapshot Sample()
    {
        _process.Refresh();
        var nowUtc = DateTime.UtcNow;
        var currentCpuTime = _process.TotalProcessorTime;

        var wallMs = (nowUtc - _lastSampleUtc).TotalMilliseconds;
        var cpuMs = (currentCpuTime - _lastProcessorTime).TotalMilliseconds;

        double cpuPercent = 0;
        if (wallMs > 25)
        {
            cpuPercent = Math.Clamp(
                (cpuMs / (wallMs * Environment.ProcessorCount)) * 100.0,
                0.0,
                100.0);
            _lastSampleUtc = nowUtc;
            _lastProcessorTime = currentCpuTime;
        }

        var workingSetMb = _process.WorkingSet64 / (1024.0 * 1024.0);
        var managedHeapMb = GC.GetTotalMemory(forceFullCollection: false) / (1024.0 * 1024.0);
        return new ProcessPerformanceSnapshot(
            Math.Round(cpuPercent, 1),
            Math.Round(workingSetMb, 1),
            Math.Round(managedHeapMb, 1));
    }
}
