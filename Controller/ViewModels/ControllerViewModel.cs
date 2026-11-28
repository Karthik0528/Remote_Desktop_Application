using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Media.Imaging;
using Shared.Diagnostics;
using Shared.Enums;
using Shared.Models;
using Shared.Mvvm;
using Shared.Security;
using Shared.Services;
using Shared.WebRtc;

namespace Controller.ViewModels;

/// <summary>
/// ViewModel for the Controller desktop dashboard managing DPAPI identity, Signalling registration,
/// pairing/connection authentication, resilient WebRTC screen reception, CPU/RAM/network diagnostics,
/// safe cleanup, and fullscreen viewing.
/// </summary>
public sealed class ControllerViewModel : ObservableObject, IDisposable
{
    private static readonly TimeSpan WebRtcHandshakeTimeout = TimeSpan.FromSeconds(12);
    private static readonly TimeSpan StreamStallThreshold = TimeSpan.FromSeconds(4);
    private const int MaxTransientPollFailures = 6;

    private readonly IControllerSessionService _sessionService;
    private readonly IPairingWorkflowService _pairingService;
    private readonly ProcessPerformanceSampler _idlePerfSampler = new();

    private CancellationTokenSource? _pollingCts;
    private CancellationTokenSource? _webRtcCts;
    private WebRtcScreenSession? _webRtcSession;
    private long _lastSignalSequenceId;
    private bool _disposed;

    private string? _activeRequestId;
    private string? _activeSessionId;
    private string? _hostDeviceId;
    private DateTimeOffset? _sessionStartedUtc;

    private string _selectedNavTab = "Viewer";
    private string _hostSessionIdInput = string.Empty;
    private string _validationMessage = "Enter the 9-digit Host Session ID (e.g. 123-456-789).";
    private bool _requestRemoteControlOnConnect;
    private ConnectionStatus _connectionStatus = ConnectionStatus.Disconnected;
    private string _statusSummary = "Not connected. Start Signalling and Host, then enter the 9-digit Session ID.";
    private string _performanceDiagnosticsSummary = "CPU: -- % • RAM: -- MB • Dropped: 0 • Buffer: 0 KB";
    private bool _isConnected;
    private bool _isConnecting;
    private bool _isFullscreen;
    private bool _fitToWindow = true;
    private RemoteControlPermission _remotePermission = RemoteControlPermission.None;
    private SessionMetrics _metrics = SessionMetrics.Empty;
    private object? _remoteFrame;
    private string _pairTargetDeviceInput = string.Empty;
    private string _pairCodeInput = string.Empty;
    private string _pairingStatusMessage = "Enter the Host's active Session ID and 8-character pairing code.";
    private double _sandboxCursorX = 160;
    private double _sandboxCursorY = 90;
    private int _sandboxClickCount;
    private string _sandboxLastKey = "None";
    private string _sandboxStatusText = "Simulated assistance sandbox inactive (View Only — zero OS input injection).";

    public ControllerViewModel()
        : this(null, null, null)
    {
    }

    public ControllerViewModel(
        IControllerSessionService? sessionService,
        IPairingWorkflowService? pairingService = null,
        DeviceTrustWorkspace? workspace = null,
        bool autoInitializeWorkspace = true)
    {
        _sessionService = sessionService ?? new UnimplementedControllerSessionService();
        _pairingService = pairingService ?? new LocalPairingWorkflowService();
        Workspace = workspace ?? new DeviceTrustWorkspace("Controller");

        Workspace.StatusMessageRaised += (category, message) =>
        {
            StatusSummary = message;
            AddLog(category, message);
        };

        PreferredQuality = StreamingQualitySettings.FromPreset(QualityPreset.Balanced);
        PreferredQuality.PropertyChanged += (_, _) => OnPropertyChanged(nameof(QualitySummary));

        ConnectCommand = new RelayCommand(ExecuteConnect, () => IsHostSessionIdValid && !IsConnected && !IsConnecting);
        DisconnectCommand = new RelayCommand(ExecuteDisconnect, () => IsConnected || IsConnecting);
        ClearSessionIdCommand = new RelayCommand(() => HostSessionIdInput = string.Empty, () => !string.IsNullOrEmpty(HostSessionIdInput) && !IsConnected);
        ToggleFullscreenCommand = new RelayCommand(() => IsFullscreen = !IsFullscreen);
        ExitFullscreenCommand = new RelayCommand(() => IsFullscreen = false, () => IsFullscreen);
        ToggleScaleModeCommand = new RelayCommand(() => FitToWindow = !FitToWindow);
        RequestRemoteControlCommand = new RelayCommand(ExecuteRequestRemoteControl, () => IsConnected && RemotePermission is RemoteControlPermission.ViewOnly or RemoteControlPermission.Revoked);
        ReleaseRemoteControlCommand = new RelayCommand(ExecuteReleaseRemoteControl, () => IsConnected && RemotePermission is RemoteControlPermission.Granted or RemoteControlPermission.Requested);
        PairDeviceCommand = new RelayCommand(ExecutePairDevice, () => SessionIdHelper.IsValid(PairTargetDeviceInput) && _pairingService.ValidatePairingCode(PairCodeInput) && !IsConnecting);
        SelectTrustedHostCommand = new RelayCommand<TrustedDevice>(ExecuteSelectTrustedHost);
        SelectNavTabCommand = new RelayCommand<string>(tab =>
        {
            if (!string.IsNullOrWhiteSpace(tab))
            {
                SelectedNavTab = tab;
            }
        });

        SampleIdlePerformance();
        AddLog("System", "Controller dashboard initialized.");
        if (autoInitializeWorkspace)
        {
            Workspace.BeginInitialize();
        }
    }

    public DeviceTrustWorkspace Workspace { get; }
    public string AppVersion => typeof(ControllerViewModel).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
    public bool IsBackendConnected => Workspace.IsRegisteredWithSignalling || _sessionService.IsTransportAvailable;
    public bool IsSandboxControlActive => IsConnected && RemotePermission == RemoteControlPermission.Granted;

    public double SandboxCursorX
    {
        get => _sandboxCursorX;
        private set => SetProperty(ref _sandboxCursorX, value);
    }

    public double SandboxCursorY
    {
        get => _sandboxCursorY;
        private set => SetProperty(ref _sandboxCursorY, value);
    }

    public int SandboxClickCount
    {
        get => _sandboxClickCount;
        private set => SetProperty(ref _sandboxClickCount, value);
    }

    public string SandboxLastKey
    {
        get => _sandboxLastKey;
        private set => SetProperty(ref _sandboxLastKey, value);
    }

    public string SandboxStatusText
    {
        get => _sandboxStatusText;
        private set => SetProperty(ref _sandboxStatusText, value);
    }

    public string SelectedNavTab
    {
        get => _selectedNavTab;
        set => SetProperty(ref _selectedNavTab, value);
    }

    public string HostSessionIdInput
    {
        get => _hostSessionIdInput;
        set
        {
            if (SetProperty(ref _hostSessionIdInput, value))
            {
                UpdateValidationState();
                RaiseCommandStates();
            }
        }
    }

    public bool IsHostSessionIdValid => SessionIdHelper.IsValid(HostSessionIdInput);

    public string ValidationMessage
    {
        get => _validationMessage;
        private set => SetProperty(ref _validationMessage, value);
    }

    public bool RequestRemoteControlOnConnect
    {
        get => _requestRemoteControlOnConnect;
        set => SetProperty(ref _requestRemoteControlOnConnect, value);
    }

    public string PairTargetDeviceInput
    {
        get => _pairTargetDeviceInput;
        set
        {
            if (SetProperty(ref _pairTargetDeviceInput, value))
            {
                PairDeviceCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string PairCodeInput
    {
        get => _pairCodeInput;
        set
        {
            if (SetProperty(ref _pairCodeInput, value))
            {
                PairDeviceCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string PairingStatusMessage
    {
        get => _pairingStatusMessage;
        private set => SetProperty(ref _pairingStatusMessage, value);
    }

    public ConnectionStatus ConnectionStatus
    {
        get => _connectionStatus;
        private set
        {
            if (SetProperty(ref _connectionStatus, value))
            {
                OnPropertyChanged(nameof(ConnectionStatusText));
            }
        }
    }

    public string ConnectionStatusText => ConnectionStatus switch
    {
        ConnectionStatus.Disconnected => "Disconnected",
        ConnectionStatus.Validating => "Validating ID",
        ConnectionStatus.Connecting => "Authenticating",
        ConnectionStatus.Reconnecting => "Reconnecting...",
        ConnectionStatus.AwaitingApproval => "Awaiting Host Approval",
        ConnectionStatus.Connected => "Viewing Stream",
        ConnectionStatus.Rejected => "Access Denied",
        ConnectionStatus.Terminated => "Terminated by Host",
        ConnectionStatus.Error => "Connection Failed",
        _ => ConnectionStatus.ToString()
    };

    public string StatusSummary
    {
        get => _statusSummary;
        private set => SetProperty(ref _statusSummary, value);
    }

    public string PerformanceDiagnosticsSummary
    {
        get => _performanceDiagnosticsSummary;
        private set => SetProperty(ref _performanceDiagnosticsSummary, value);
    }

    public bool IsConnected
    {
        get => _isConnected;
        private set
        {
            if (SetProperty(ref _isConnected, value))
            {
                Workspace.IsInActiveSession = value;
                RaiseCommandStates();
            }
        }
    }

    public bool IsConnecting
    {
        get => _isConnecting;
        private set
        {
            if (SetProperty(ref _isConnecting, value))
            {
                RaiseCommandStates();
            }
        }
    }

    public bool IsFullscreen
    {
        get => _isFullscreen;
        set
        {
            if (SetProperty(ref _isFullscreen, value))
            {
                OnPropertyChanged(nameof(FullscreenButtonLabel));
                ExitFullscreenCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string FullscreenButtonLabel => IsFullscreen ? "Exit Fullscreen (Esc)" : "Fullscreen (F11)";

    public bool FitToWindow
    {
        get => _fitToWindow;
        set
        {
            if (SetProperty(ref _fitToWindow, value))
            {
                OnPropertyChanged(nameof(ScaleModeLabel));
            }
        }
    }

    public string ScaleModeLabel => FitToWindow ? "Scale: Fit Window" : "Scale: 1:1 Original";

    public RemoteControlPermission RemotePermission
    {
        get => _remotePermission;
        private set
        {
            if (SetProperty(ref _remotePermission, value))
            {
                OnPropertyChanged(nameof(RemotePermissionText));
                OnPropertyChanged(nameof(IsSandboxControlActive));
                UpdateSandboxStatusText();
                RaiseCommandStates();
            }
        }
    }

    public string RemotePermissionText => RemotePermission switch
    {
        RemoteControlPermission.Granted => "Simulated Control Granted",
        RemoteControlPermission.Requested => "Control Approval Pending",
        RemoteControlPermission.ViewOnly => "View Only (Remote Input Off)",
        RemoteControlPermission.Revoked => "Control Revoked by Host",
        _ => "Not Connected"
    };

    private void UpdateSandboxStatusText()
    {
        SandboxStatusText = RemotePermission switch
        {
            RemoteControlPermission.Granted when IsConnected =>
                $"Simulated Sandbox Active • Cursor ({SandboxCursorX:F0}, {SandboxCursorY:F0}) • Clicks: {SandboxClickCount} • Last Key: {SandboxLastKey}",
            RemoteControlPermission.Requested when IsConnected =>
                "Awaiting explicit Host approval for simulated assistance sandbox...",
            RemoteControlPermission.Revoked when IsConnected =>
                "Simulated sandbox control revoked by Host — returned to View Only.",
            _ => "Simulated assistance sandbox inactive (View Only — zero OS input injection)."
        };
    }

    public bool RecordSandboxPointerMove(double x, double y)
    {
        if (!IsSandboxControlActive)
        {
            return false;
        }

        SandboxCursorX = Math.Clamp(Math.Round(x, 1), 0, 10000);
        SandboxCursorY = Math.Clamp(Math.Round(y, 1), 0, 10000);
        UpdateSandboxStatusText();
        _webRtcSession?.SendSimulatedSandboxEvent(new SimulatedSandboxEvent("Move", (int)Math.Round(SandboxCursorX), (int)Math.Round(SandboxCursorY), string.Empty, DateTimeOffset.UtcNow));
        return true;
    }

    public bool RecordSandboxClick(double x, double y)
    {
        if (!IsSandboxControlActive)
        {
            return false;
        }

        SandboxCursorX = Math.Clamp(Math.Round(x, 1), 0, 10000);
        SandboxCursorY = Math.Clamp(Math.Round(y, 1), 0, 10000);
        SandboxClickCount++;
        UpdateSandboxStatusText();
        _webRtcSession?.SendSimulatedSandboxEvent(new SimulatedSandboxEvent("Click", (int)Math.Round(SandboxCursorX), (int)Math.Round(SandboxCursorY), "LeftClick", DateTimeOffset.UtcNow));
        AddLog("Sandbox", $"Simulated click #{SandboxClickCount} inside isolated test canvas at ({SandboxCursorX:F0}, {SandboxCursorY:F0}).");
        return true;
    }

    public bool RecordSandboxKey(string keyLabel)
    {
        if (!IsSandboxControlActive || string.IsNullOrWhiteSpace(keyLabel))
        {
            return false;
        }

        SandboxLastKey = keyLabel.Trim();
        UpdateSandboxStatusText();
        _webRtcSession?.SendSimulatedSandboxEvent(new SimulatedSandboxEvent("Key", (int)Math.Round(SandboxCursorX), (int)Math.Round(SandboxCursorY), SandboxLastKey, DateTimeOffset.UtcNow));
        AddLog("Sandbox", $"Simulated key '{SandboxLastKey}' inside isolated test canvas.");
        return true;
    }

    public SessionMetrics Metrics
    {
        get => _metrics;
        private set
        {
            if (SetProperty(ref _metrics, value))
            {
                OnPropertyChanged(nameof(LatencyDisplay));
                OnPropertyChanged(nameof(FpsDisplay));
                OnPropertyChanged(nameof(BitrateDisplay));
                OnPropertyChanged(nameof(ResolutionDisplay));
                OnPropertyChanged(nameof(TransportDisplay));
                if (value.ProcessCpuPercent is double cpu && value.ProcessMemoryMb is double mem)
                {
                    PerformanceDiagnosticsSummary =
                        $"CPU: {cpu:F1}% • RAM: {mem:F0} MB • Dropped: {value.FramesDropped} • Buffer: {value.BufferKilobytes ?? 0:F0} KB";
                }
            }
        }
    }

    public string LatencyDisplay => Metrics.LatencyMs is int ms ? $"{ms} ms" : "-- ms";
    public string FpsDisplay => Metrics.FramesPerSecond is double fps ? $"{fps:F1} fps" : "-- fps";
    public string BitrateDisplay => Metrics.BitrateMbps is double mbps ? $"{mbps:F2} Mbps" : "-- Mbps";
    public string ResolutionDisplay => Metrics.VideoResolution;
    public string TransportDisplay => Metrics.TransportPath switch
    {
        TransportPath.DirectP2P => "Direct P2P (WebRTC)",
        TransportPath.StunAssisted => "STUN NAT Traversal",
        TransportPath.TurnRelay => "TURN Relay",
        _ => "Not Connected"
    };

    public object? RemoteFrame
    {
        get => _remoteFrame;
        private set
        {
            if (SetProperty(ref _remoteFrame, value))
            {
                OnPropertyChanged(nameof(HasRemoteFrame));
            }
        }
    }

    public bool HasRemoteFrame => RemoteFrame is not null;

    public StreamingQualitySettings PreferredQuality { get; }
    public string QualitySummary => PreferredQuality.Summary;

    public IReadOnlyList<QualityPreset> AvailablePresets { get; } =
    [
        QualityPreset.LowLatency,
        QualityPreset.Balanced,
        QualityPreset.HighQuality,
        QualityPreset.Custom
    ];

    public IReadOnlyList<int> AvailableFpsOptions { get; } = [15, 30, 60];
    public IReadOnlyList<int> AvailableScaleOptions { get; } = [50, 75, 100];

    public ObservableCollection<ActivityLogEntry> ActivityLog { get; } = [];

    public RelayCommand ConnectCommand { get; }
    public RelayCommand DisconnectCommand { get; }
    public RelayCommand ClearSessionIdCommand { get; }
    public RelayCommand ToggleFullscreenCommand { get; }
    public RelayCommand ExitFullscreenCommand { get; }
    public RelayCommand ToggleScaleModeCommand { get; }
    public RelayCommand RequestRemoteControlCommand { get; }
    public RelayCommand ReleaseRemoteControlCommand { get; }
    public RelayCommand PairDeviceCommand { get; }
    public RelayCommand<TrustedDevice> SelectTrustedHostCommand { get; }
    public RelayCommand<string> SelectNavTabCommand { get; }

    private void UpdateValidationState()
    {
        OnPropertyChanged(nameof(IsHostSessionIdValid));
        if (string.IsNullOrWhiteSpace(HostSessionIdInput))
        {
            ValidationMessage = "Enter the 9-digit Host Session ID (e.g. 123-456-789).";
        }
        else if (IsHostSessionIdValid)
        {
            ValidationMessage = $"Valid Session ID format: {SessionIdHelper.Format(HostSessionIdInput)}";
        }
        else
        {
            ValidationMessage = "Session ID must contain 9 digits (hyphens or spaces optional).";
        }
    }

    private async void ExecuteConnect()
    {
        if (!IsHostSessionIdValid)
        {
            ValidationMessage = "Please enter a valid 9-digit Session ID before connecting.";
            return;
        }

        await InitiateAuthenticatedSessionAsync(HostSessionIdInput, pairingCode: null);
    }

    private async void ExecutePairDevice()
    {
        var formattedCode = PairingCodeHelper.Format(PairCodeInput);
        PairCodeInput = formattedCode;
        HostSessionIdInput = SessionIdHelper.Format(PairTargetDeviceInput);
        await InitiateAuthenticatedSessionAsync(PairTargetDeviceInput, formattedCode);
    }

    private async Task InitiateAuthenticatedSessionAsync(string rawSessionId, string? pairingCode)
    {
        var formattedId = SessionIdHelper.Format(rawSessionId);
        ConnectionStatus = ConnectionStatus.Connecting;
        IsConnecting = true;

        if (!await Workspace.RegisterDeviceAsync())
        {
            IsConnecting = false;
            ConnectionStatus = ConnectionStatus.Error;
            PairingStatusMessage = StatusSummary;
            return;
        }

        OnPropertyChanged(nameof(IsBackendConnected));
        var accessResult = await Workspace.AuthClient.RequestSessionAccessAsync(
            Workspace.SignallingUrl,
            formattedId,
            pairingCode,
            RequestRemoteControlOnConnect);

        if (!accessResult.IsSuccess || accessResult.Data is null)
        {
            IsConnecting = false;
            ConnectionStatus = accessResult.StatusCode == 403 ? ConnectionStatus.Rejected : ConnectionStatus.Error;
            StatusSummary = accessResult.Message;
            PairingStatusMessage = accessResult.Message;
            AddLog("Auth", accessResult.Message);
            await Workspace.RecordAuditAsync("SessionAuthFailed", "Warning", null, false, accessResult.Message);
            return;
        }

        _activeRequestId = accessResult.Data.RequestId;
        _activeSessionId = formattedId;
        ConnectionStatus = ConnectionStatus.AwaitingApproval;
        StatusSummary = accessResult.Data.Message;
        PairingStatusMessage = accessResult.Data.Message;
        AddLog("Auth", accessResult.Data.Message);

        StartPollingStatus();
    }

    private async void ExecuteDisconnect()
    {
        await CleanupSessionAsync(
            SessionOutcome.Completed,
            ConnectionStatus.Disconnected,
            "Disconnected from Host session.",
            recordAudit: true);
    }

    private async Task CleanupSessionAsync(SessionOutcome outcome, ConnectionStatus targetStatus, string message, bool recordAudit)
    {
        StopWebRtcReceiver();
        StopPolling();

        if (_sessionStartedUtc is not null && _hostDeviceId is not null)
        {
            await Workspace.AddSessionHistoryAsync(new SessionHistoryRecord(
                Guid.NewGuid().ToString("N"),
                "Host",
                _hostDeviceId,
                _sessionStartedUtc.Value,
                DateTimeOffset.UtcNow,
                outcome,
                RemotePermission,
                message));
        }

        if (recordAudit)
        {
            await Workspace.RecordAuditAsync("SessionEnded", outcome == SessionOutcome.Completed ? "Info" : "Warning", _hostDeviceId, outcome == SessionOutcome.Completed, message);
        }

        _activeRequestId = null;
        _activeSessionId = null;
        _hostDeviceId = null;
        _sessionStartedUtc = null;
        IsConnected = false;
        IsConnecting = false;
        RemoteFrame = null;
        Metrics = SessionMetrics.Empty;
        SandboxCursorX = 160;
        SandboxCursorY = 90;
        SandboxClickCount = 0;
        SandboxLastKey = "None";
        RemotePermission = RemoteControlPermission.None;
        ConnectionStatus = targetStatus;
        StatusSummary = message;
        PairingStatusMessage = message;
        SampleIdlePerformance();
        AddLog("Connection", message);
    }

    private async void ExecuteRequestRemoteControl()
    {
        if (!IsConnected || string.IsNullOrWhiteSpace(_activeSessionId))
        {
            return;
        }

        var resp = await Workspace.AuthClient.RequestOrReleaseSimulatedControlAsync(
            Workspace.SignallingUrl,
            _activeSessionId,
            requestControl: true);

        if (!resp.IsSuccess || resp.Data is null)
        {
            StatusSummary = resp.Message;
            AddLog("Control", resp.Message);
            return;
        }

        RemotePermission = resp.Data.Permission;
        StatusSummary = resp.Data.Message;
        AddLog("Control", resp.Data.Message);
        await Workspace.RecordAuditAsync("ControlRequested", "Info", _hostDeviceId, true, resp.Data.Message);
    }

    private async void ExecuteReleaseRemoteControl()
    {
        if (!IsConnected || string.IsNullOrWhiteSpace(_activeSessionId))
        {
            return;
        }

        var resp = await Workspace.AuthClient.RequestOrReleaseSimulatedControlAsync(
            Workspace.SignallingUrl,
            _activeSessionId,
            requestControl: false);

        if (resp.IsSuccess && resp.Data is not null)
        {
            RemotePermission = resp.Data.Permission;
            StatusSummary = resp.Data.Message;
            AddLog("Control", resp.Data.Message);
        }
        else
        {
            RemotePermission = RemoteControlPermission.ViewOnly;
            StatusSummary = resp.Message;
            AddLog("Control", resp.Message);
        }

        await Workspace.RecordAuditAsync("ControlReleased", "Info", _hostDeviceId, true, StatusSummary);
    }

    private void ExecuteSelectTrustedHost(TrustedDevice? device)
    {
        if (device is null)
        {
            return;
        }

        SelectedNavTab = "Viewer";
        StatusSummary = $"Selected trusted host {device.DeviceName} ({device.OnlineStatus}). Enter its active 9-digit Session ID to connect.";
        AddLog("Devices", StatusSummary);
    }

    private void StartPollingStatus()
    {
        StopPolling();
        _pollingCts = new CancellationTokenSource();
        var ct = _pollingCts.Token;
        _ = PollStatusLoopAsync(ct);
    }

    private void StopPolling()
    {
        _pollingCts?.Cancel();
        _pollingCts?.Dispose();
        _pollingCts = null;
    }

    private async Task PollStatusLoopAsync(CancellationToken ct)
    {
        var consecutiveErrors = 0;
        try
        {
            while (!ct.IsCancellationRequested && _activeSessionId is not null && _activeRequestId is not null)
            {
                var statusResp = await Workspace.AuthClient.GetRequestStatusAsync(
                    Workspace.SignallingUrl,
                    _activeSessionId,
                    _activeRequestId,
                    ct);

                if (statusResp.IsSuccess && statusResp.Data is not null)
                {
                    consecutiveErrors = 0;
                    var dto = statusResp.Data;
                    if (dto.Status == ConnectionStatus.Connected)
                    {
                        var newlyConnected = !IsConnected;
                        var previousPermission = RemotePermission;
                        IsConnecting = false;
                        IsConnected = true;
                        _hostDeviceId = dto.HostDeviceId;
                        RemotePermission = dto.Permission;
                        OnPropertyChanged(nameof(IsSandboxControlActive));

                        if (!newlyConnected && previousPermission != dto.Permission)
                        {
                            StatusSummary = dto.Permission == RemoteControlPermission.Granted
                                ? "Host approved simulated assistance sandbox control."
                                : $"Simulated assistance permission changed to {dto.Permission}.";
                            AddLog("Control", StatusSummary);
                        }

                        if (newlyConnected)
                        {
                            _sessionStartedUtc = DateTimeOffset.UtcNow;
                            ConnectionStatus = ConnectionStatus.Connected;
                            SelectedNavTab = "Viewer";
                            StatusSummary = $"{dto.Message} Connecting WebRTC screen stream...";
                            AddLog("Session", StatusSummary);
                            await Workspace.RecordAuditAsync("SessionAuthorized", "Info", dto.HostDeviceId, true, $"Authorized by Host {dto.HostDeviceName}.", ct);

                            if (dto.PairingVerified)
                            {
                                PairingStatusMessage = $"Paired & authorized with Host {dto.HostDeviceName}.";
                                await Workspace.SaveTrustedDeviceAsync(new TrustedDevice(
                                    dto.HostDeviceId,
                                    dto.HostDeviceName,
                                    "Windows",
                                    dto.HostThumbprint,
                                    DeviceTrustState.Trusted,
                                    DeviceOnlineStatus.InSession,
                                    AllowViewScreen: true,
                                    AllowRemoteInput: false,
                                    PairedAtUtc: DateTimeOffset.UtcNow,
                                    LastSeenAtUtc: DateTimeOffset.UtcNow), ct);
                            }

                            StartWebRtcReceiver(_activeSessionId, dto.HostDeviceId);
                        }
                    }
                    else if (dto.Status is ConnectionStatus.Rejected or ConnectionStatus.Terminated)
                    {
                        await CleanupSessionAsync(
                            dto.Status == ConnectionStatus.Rejected ? SessionOutcome.Rejected : SessionOutcome.TerminatedByHost,
                            dto.Status,
                            $"{dto.Message} Fresh Host approval is required to start a new session.",
                            recordAudit: true);
                        break;
                    }
                }
                else if (statusResp.StatusCode is 403 or 404)
                {
                    await CleanupSessionAsync(
                        SessionOutcome.TerminatedByHost,
                        ConnectionStatus.Terminated,
                        $"{statusResp.Message} Fresh Host approval is required.",
                        recordAudit: true);
                    break;
                }
                else if (!statusResp.IsSuccess)
                {
                    consecutiveErrors++;
                    if (consecutiveErrors == 2)
                    {
                        ConnectionStatus = ConnectionStatus.Reconnecting;
                        StatusSummary = "Temporary Signalling interruption — retrying...";
                    }
                    else if (consecutiveErrors >= MaxTransientPollFailures)
                    {
                        await CleanupSessionAsync(
                            SessionOutcome.Failed,
                            ConnectionStatus.Error,
                            $"Lost Signalling connectivity: {statusResp.Message}",
                            recordAudit: true);
                        break;
                    }
                }

                await Task.Delay(TimeSpan.FromMilliseconds(1200), ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on disconnect.
        }
    }

    private void StartWebRtcReceiver(string sessionId, string hostDeviceId)
    {
        StopWebRtcReceiver();
        _webRtcCts = new CancellationTokenSource();
        _lastSignalSequenceId = 0;
        var ct = _webRtcCts.Token;

        var rtc = new WebRtcScreenSession(Workspace.ConnectivitySettings, isOfferer: false);
        _webRtcSession = rtc;

        rtc.OnLocalSdpReady += async answerJson =>
        {
            if (!ct.IsCancellationRequested)
            {
                await Workspace.AuthClient.SendWebRtcSignalAsync(Workspace.SignallingUrl, sessionId, hostDeviceId, "answer", answerJson, ct);
            }
        };

        rtc.OnLocalIceCandidate += async iceJson =>
        {
            if (!ct.IsCancellationRequested)
            {
                await Workspace.AuthClient.SendWebRtcSignalAsync(Workspace.SignallingUrl, sessionId, hostDeviceId, "ice", iceJson, ct);
            }
        };

        rtc.OnIceConnectionStateChanged += state =>
        {
            Dispatch(() =>
            {
                AddLog("WebRTC", $"ICE state: {state}");
                if (state == SIPSorcery.Net.RTCIceConnectionState.connected)
                {
                    ConnectionStatus = ConnectionStatus.Connected;
                    StatusSummary = "Encrypted WebRTC screen stream connected (View Only).";
                }
                else if (state == SIPSorcery.Net.RTCIceConnectionState.disconnected && IsConnected)
                {
                    ConnectionStatus = ConnectionStatus.Reconnecting;
                    StatusSummary = "Temporary WebRTC interruption — waiting for peer recovery...";
                }
                else if (state == SIPSorcery.Net.RTCIceConnectionState.failed && IsConnected)
                {
                    _ = CleanupSessionAsync(
                        SessionOutcome.Failed,
                        ConnectionStatus.Error,
                        "WebRTC peer connection failed. Verify network/firewall rules or configure a TURN relay.",
                        recordAudit: true);
                }
            });
        };

        rtc.OnFrameReceived += frame =>
        {
            try
            {
                using var ms = new MemoryStream(frame.JpegBytes, writable: false);
                var bitmap = new BitmapImage();
                bitmap.BeginInit();
                bitmap.CacheOption = BitmapCacheOption.OnLoad;
                bitmap.StreamSource = ms;
                bitmap.EndInit();
                bitmap.Freeze();

                Dispatch(() =>
                {
                    RemoteFrame = bitmap;
                    if (ConnectionStatus == ConnectionStatus.Reconnecting)
                    {
                        ConnectionStatus = ConnectionStatus.Connected;
                        StatusSummary = "WebRTC screen stream recovered.";
                    }
                });
            }
            catch
            {
                // Skip malformed frame silently and continue receiving subsequent frames.
            }
        };

        rtc.OnMetricsMeasured += measured =>
        {
            Dispatch(() => Metrics = measured);
        };

        _ = PollWebRtcSignalsLoopAsync(rtc, sessionId, ct);
    }

    private void StopWebRtcReceiver()
    {
        _webRtcCts?.Cancel();
        _webRtcCts?.Dispose();
        _webRtcCts = null;

        _webRtcSession?.Dispose();
        _webRtcSession = null;
    }

    private async Task PollWebRtcSignalsLoopAsync(WebRtcScreenSession rtc, string sessionId, CancellationToken ct)
    {
        try
        {
            var lastPingAt = DateTimeOffset.MinValue;
            var startedUtc = DateTimeOffset.UtcNow;

            while (!ct.IsCancellationRequested && IsConnected)
            {
                var poll = await Workspace.AuthClient.PollWebRtcSignalsAsync(Workspace.SignallingUrl, sessionId, _lastSignalSequenceId, ct);
                if (poll.IsSuccess && poll.Data is { Count: > 0 })
                {
                    foreach (var sig in poll.Data)
                    {
                        _lastSignalSequenceId = Math.Max(_lastSignalSequenceId, sig.SequenceId);
                        if (string.Equals(sig.SignalType, "offer", StringComparison.OrdinalIgnoreCase))
                        {
                            await rtc.HandleRemoteSdpAsync(sig.Payload);
                        }
                        else if (string.Equals(sig.SignalType, "ice", StringComparison.OrdinalIgnoreCase))
                        {
                            rtc.AddRemoteIceCandidate(sig.Payload);
                        }
                    }
                }

                if (!rtc.IsScreenChannelOpen && DateTimeOffset.UtcNow - startedUtc > WebRtcHandshakeTimeout)
                {
                    Dispatch(() => _ = CleanupSessionAsync(
                        SessionOutcome.Failed,
                        ConnectionStatus.Error,
                        "WebRTC screen stream handshake timed out after 12s. Verify UDP/STUN reachability or configure TURN.",
                        recordAudit: true));
                    break;
                }

                if (rtc.IsScreenChannelOpen && DateTimeOffset.UtcNow - rtc.LastActivityUtc > StreamStallThreshold)
                {
                    Dispatch(() =>
                    {
                        if (ConnectionStatus == ConnectionStatus.Connected)
                        {
                            ConnectionStatus = ConnectionStatus.Reconnecting;
                            StatusSummary = "No frames received recently — monitoring WebRTC connection...";
                        }
                    });
                }

                if (DateTimeOffset.UtcNow - lastPingAt >= TimeSpan.FromSeconds(1.5))
                {
                    rtc.SendTelemetryPing();
                    lastPingAt = DateTimeOffset.UtcNow;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(350), ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on disconnect.
        }
        catch (Exception ex)
        {
            Dispatch(() => AddLog("WebRTC", $"Receiver signalling error: {ex.Message}"));
        }
    }

    private void SampleIdlePerformance()
    {
        var perf = _idlePerfSampler.Sample();
        PerformanceDiagnosticsSummary = $"CPU: {perf.CpuPercent:F1}% • RAM: {perf.WorkingSetMb:F0} MB (Heap {perf.ManagedHeapMb:F0} MB) • Idle";
    }

    private void RaiseCommandStates()
    {
        ConnectCommand.RaiseCanExecuteChanged();
        DisconnectCommand.RaiseCanExecuteChanged();
        ClearSessionIdCommand.RaiseCanExecuteChanged();
        RequestRemoteControlCommand.RaiseCanExecuteChanged();
        ReleaseRemoteControlCommand.RaiseCanExecuteChanged();
        PairDeviceCommand.RaiseCanExecuteChanged();
    }

    private void AddLog(string category, string message)
    {
        ActivityLog.Insert(0, new ActivityLogEntry(DateTimeOffset.Now, category, message));
        while (ActivityLog.Count > 100)
        {
            ActivityLog.RemoveAt(ActivityLog.Count - 1);
        }
    }

    private static void Dispatch(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
        {
            action();
            return;
        }

        _ = dispatcher.BeginInvoke(action);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        StopWebRtcReceiver();
        StopPolling();
        Workspace.Dispose();
    }
}
