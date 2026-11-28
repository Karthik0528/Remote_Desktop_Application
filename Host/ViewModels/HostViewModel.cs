using System.Collections.ObjectModel;
using System.Windows;
using Host.Services;
using Shared.Diagnostics;
using Shared.Enums;
using Shared.Models;
using Shared.Mvvm;
using Shared.Security;
using Shared.Services;
using Shared.WebRtc;

namespace Host.ViewModels;

/// <summary>
/// ViewModel for the Host desktop dashboard managing DPAPI identity, Signalling registration,
/// single-use pairing codes, explicit consent approvals, resilient WebRTC screen streaming,
/// performance diagnostics, and safe session cleanup.
/// </summary>
public sealed class HostViewModel : ObservableObject, IDisposable
{
    private static readonly TimeSpan WebRtcHandshakeTimeout = TimeSpan.FromSeconds(12);
    private const int MaxTransientPollFailures = 6;
    private const int MaxWebRtcReconnectAttempts = 3;

    private readonly IHostSessionService _sessionService;
    private readonly IPairingWorkflowService _pairingService;
    private readonly SessionPermissionManager _permissionManager = new();
    private readonly ProcessPerformanceSampler _idlePerfSampler = new();
    private readonly Action<string> _copyToClipboard;

    private CancellationTokenSource? _pollingCts;
    private CancellationTokenSource? _streamingCts;
    private WebRtcScreenSession? _webRtcSession;
    private long _lastSignalSequenceId;
    private string? _activeControllerDeviceId;
    private int _reconnectAttempts;
    private bool _disposed;

    private string _sessionId;
    private bool _isSessionIdCopied;
    private string _selectedNavTab = "Session";
    private ConnectionStatus _connectionStatus = ConnectionStatus.Offline;
    private string _statusSummary = "Ready locally. Click Start Sharing to register with Signalling and accept authenticated requests.";
    private string _measuredStreamingSummary = "Idle — streaming starts only after explicit Host approval.";
    private string _performanceDiagnosticsSummary = "CPU: -- % • RAM: -- MB • Encode: -- ms • Dropped: 0";
    private string _sandboxActivitySummary = "Simulated assistance sandbox inactive (View Only).";
    private PendingControlPermissionDto? _pendingControlRequest;
    private bool _isSharing;
    private bool _isSessionActive;
    private IncomingConnectionRequest? _pendingRequest;
    private bool _allowControlOnApprove;
    private ConnectedDeviceInfo? _connectedDevice;
    private RemoteControlPermission _activePermission = RemoteControlPermission.None;
    private PairingTokenInfo? _activePairingToken;
    private bool _isPairingCodeCopied;
    private DateTimeOffset? _activeSessionStartedUtc;

    public HostViewModel()
        : this(null, null, null, null)
    {
    }

    public HostViewModel(
        IHostSessionService? sessionService,
        IPairingWorkflowService? pairingService = null,
        DeviceTrustWorkspace? workspace = null,
        Action<string>? copyToClipboard = null,
        bool autoInitializeWorkspace = true)
    {
        _sessionService = sessionService ?? new UnimplementedHostSessionService();
        _pairingService = pairingService ?? new LocalPairingWorkflowService();
        Workspace = workspace ?? new DeviceTrustWorkspace("Host");
        _copyToClipboard = copyToClipboard ?? (text => Clipboard.SetText(text));
        _sessionId = SessionIdHelper.GenerateFormattedId();

        Workspace.StatusMessageRaised += (category, message) =>
        {
            StatusSummary = message;
            AddLog(category, message);
        };
        Workspace.DeviceRevokedOnServerAsync += HandleDeviceRevokedAsync;

        QualitySettings = StreamingQualitySettings.FromPreset(QualityPreset.Balanced);
        QualitySettings.PropertyChanged += (_, _) => OnPropertyChanged(nameof(QualitySummary));

        CopySessionIdCommand = new RelayCommand(ExecuteCopySessionId);
        RegenerateSessionIdCommand = new RelayCommand(ExecuteRegenerateSessionId, () => !IsSharing && !IsSessionActive);
        StartSharingCommand = new RelayCommand(ExecuteStartSharing, () => !IsSharing);
        StopSharingCommand = new RelayCommand(ExecuteStopSharing, () => IsSharing || IsSessionActive);
        TerminateSessionCommand = new RelayCommand(ExecuteTerminateSession, () => IsSharing || IsSessionActive);
        ApproveRequestCommand = new RelayCommand(ExecuteApproveRequest, () => PendingRequest is not null);
        DenyRequestCommand = new RelayCommand(ExecuteDenyRequest, () => PendingRequest is not null);
        RevokeRemoteControlCommand = new RelayCommand(ExecuteRevokeRemoteControl, () => IsSessionActive && ActivePermission == RemoteControlPermission.Granted);
        GrantSimulatedControlCommand = new RelayCommand(ExecuteGrantSimulatedControl, () => IsSessionActive && PendingControlRequest is not null);
        DenySimulatedControlCommand = new RelayCommand(ExecuteDenySimulatedControl, () => IsSessionActive && PendingControlRequest is not null);
        GeneratePairingCodeCommand = new RelayCommand(ExecuteGeneratePairingCode);
        CopyPairingCodeCommand = new RelayCommand(ExecuteCopyPairingCode, () => ActivePairingToken is not null && ActivePairingToken.Status == PairingCodeStatus.Active);
        CancelPairingCodeCommand = new RelayCommand(ExecuteCancelPairingCode, () => ActivePairingToken is not null && ActivePairingToken.Status == PairingCodeStatus.Active);
        SelectNavTabCommand = new RelayCommand<string>(tab =>
        {
            if (!string.IsNullOrWhiteSpace(tab))
            {
                SelectedNavTab = tab;
            }
        });

        SampleIdlePerformance();
        AddLog("System", $"Host dashboard initialized on {LocalDeviceName}.");
        if (autoInitializeWorkspace)
        {
            Workspace.BeginInitialize();
        }
    }

    public DeviceTrustWorkspace Workspace { get; }
    public string AppVersion => typeof(HostViewModel).Assembly.GetName().Version?.ToString(3) ?? "1.0.0";
    public string LocalDeviceName => Environment.MachineName;
    public string LocalOsDescription => $"Windows ({Environment.OSVersion.Version})";
    public bool IsBackendConnected => Workspace.IsRegisteredWithSignalling || _sessionService.IsTransportAvailable;
    public bool IsUnattendedAccessEnabled => false;

    public string SessionId
    {
        get => _sessionId;
        private set => SetProperty(ref _sessionId, value);
    }

    public bool IsSessionIdCopied
    {
        get => _isSessionIdCopied;
        private set => SetProperty(ref _isSessionIdCopied, value);
    }

    public string SelectedNavTab
    {
        get => _selectedNavTab;
        set => SetProperty(ref _selectedNavTab, value);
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
        ConnectionStatus.Offline => "Offline",
        ConnectionStatus.Ready => "Listening (Auth Ready)",
        ConnectionStatus.Reconnecting => "Reconnecting...",
        ConnectionStatus.AwaitingApproval => "Awaiting Consent",
        ConnectionStatus.Connected => "Screen Sharing Active",
        ConnectionStatus.Terminated => "Terminated",
        ConnectionStatus.Error => "Auth / Connection Error",
        _ => ConnectionStatus.ToString()
    };

    public string StatusSummary
    {
        get => _statusSummary;
        private set => SetProperty(ref _statusSummary, value);
    }

    public string MeasuredStreamingSummary
    {
        get => _measuredStreamingSummary;
        private set => SetProperty(ref _measuredStreamingSummary, value);
    }

    public string PerformanceDiagnosticsSummary
    {
        get => _performanceDiagnosticsSummary;
        private set => SetProperty(ref _performanceDiagnosticsSummary, value);
    }

    public string SandboxActivitySummary
    {
        get => _sandboxActivitySummary;
        private set => SetProperty(ref _sandboxActivitySummary, value);
    }

    public PendingControlPermissionDto? PendingControlRequest
    {
        get => _pendingControlRequest;
        private set
        {
            if (SetProperty(ref _pendingControlRequest, value))
            {
                OnPropertyChanged(nameof(HasPendingControlRequest));
                GrantSimulatedControlCommand.RaiseCanExecuteChanged();
                DenySimulatedControlCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool HasPendingControlRequest => PendingControlRequest is not null;

    public bool IsSharing
    {
        get => _isSharing;
        private set
        {
            if (SetProperty(ref _isSharing, value))
            {
                RaiseCommandStates();
            }
        }
    }

    public bool IsSessionActive
    {
        get => _isSessionActive;
        private set
        {
            if (SetProperty(ref _isSessionActive, value))
            {
                Workspace.IsInActiveSession = value;
                RaiseCommandStates();
            }
        }
    }

    public IncomingConnectionRequest? PendingRequest
    {
        get => _pendingRequest;
        set
        {
            if (SetProperty(ref _pendingRequest, value))
            {
                OnPropertyChanged(nameof(HasPendingRequest));
                if (value is not null)
                {
                    AllowControlOnApprove = false;
                }
                RaiseCommandStates();
            }
        }
    }

    public bool HasPendingRequest => PendingRequest is not null;

    public bool AllowControlOnApprove
    {
        get => _allowControlOnApprove;
        set => SetProperty(ref _allowControlOnApprove, value);
    }

    public ConnectedDeviceInfo? ConnectedDevice
    {
        get => _connectedDevice;
        set
        {
            if (SetProperty(ref _connectedDevice, value))
            {
                OnPropertyChanged(nameof(HasConnectedDevice));
                ActivePermission = value?.Permission ?? RemoteControlPermission.None;
            }
        }
    }

    public bool HasConnectedDevice => ConnectedDevice is not null;

    public RemoteControlPermission ActivePermission
    {
        get => _activePermission;
        private set
        {
            if (SetProperty(ref _activePermission, value))
            {
                OnPropertyChanged(nameof(ActivePermissionText));
                RaiseCommandStates();
            }
        }
    }

    public string ActivePermissionText => ActivePermission switch
    {
        RemoteControlPermission.Granted => "Simulated Assistance Granted (Sandbox Only — No OS Input)",
        RemoteControlPermission.ViewOnly => "View Only Screen Sharing Active",
        RemoteControlPermission.Revoked => "Simulated Assistance Withdrawn (View Only)",
        _ => "No Active Session"
    };

    public PairingTokenInfo? ActivePairingToken
    {
        get => _activePairingToken;
        private set
        {
            if (SetProperty(ref _activePairingToken, value))
            {
                OnPropertyChanged(nameof(HasActivePairingToken));
                OnPropertyChanged(nameof(PairingCodeDisplay));
                OnPropertyChanged(nameof(PairingExpiryDisplay));
                CopyPairingCodeCommand.RaiseCanExecuteChanged();
                CancelPairingCodeCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool HasActivePairingToken => ActivePairingToken is not null && ActivePairingToken.Status == PairingCodeStatus.Active;
    public string PairingCodeDisplay => HasActivePairingToken ? ActivePairingToken!.Code : "---- ----";
    public string PairingExpiryDisplay => ActivePairingToken?.ExpirySummary ?? "No active one-time pairing token";

    public bool IsPairingCodeCopied
    {
        get => _isPairingCodeCopied;
        private set => SetProperty(ref _isPairingCodeCopied, value);
    }

    public StreamingQualitySettings QualitySettings { get; }
    public string QualitySummary => QualitySettings.Summary;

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

    public RelayCommand CopySessionIdCommand { get; }
    public RelayCommand RegenerateSessionIdCommand { get; }
    public RelayCommand StartSharingCommand { get; }
    public RelayCommand StopSharingCommand { get; }
    public RelayCommand TerminateSessionCommand { get; }
    public RelayCommand ApproveRequestCommand { get; }
    public RelayCommand DenyRequestCommand { get; }
    public RelayCommand RevokeRemoteControlCommand { get; }
    public RelayCommand GrantSimulatedControlCommand { get; }
    public RelayCommand DenySimulatedControlCommand { get; }
    public RelayCommand GeneratePairingCodeCommand { get; }
    public RelayCommand CopyPairingCodeCommand { get; }
    public RelayCommand CancelPairingCodeCommand { get; }
    public RelayCommand<string> SelectNavTabCommand { get; }

    private void ExecuteCopySessionId()
    {
        try
        {
            _copyToClipboard(SessionId);
            IsSessionIdCopied = true;
            StatusSummary = $"Session ID {SessionId} copied to clipboard.";
            AddLog("Session", $"Copied session ID {SessionId} to clipboard.");
        }
        catch (Exception ex)
        {
            StatusSummary = $"Unable to copy session ID: {ex.Message}";
        }
    }

    private void ExecuteRegenerateSessionId()
    {
        SessionId = SessionIdHelper.GenerateFormattedId();
        IsSessionIdCopied = false;
        StatusSummary = $"Generated new local session ID {SessionId}.";
        AddLog("Session", $"Regenerated local session ID: {SessionId}.");
    }

    private async void ExecuteGeneratePairingCode()
    {
        var token = _pairingService.CreateLocalPairingToken(TimeSpan.FromMinutes(10));
        ActivePairingToken = token;
        IsPairingCodeCopied = false;

        await Workspace.RecordAuditAsync("PairingCodeGenerated", "Info", null, true, $"Generated single-use pairing code ({token.ExpirySummary}).");

        if (IsSharing)
        {
            var publishResult = await Workspace.AuthClient.PublishPairingCodeAsync(
                Workspace.SignallingUrl,
                SessionId,
                token.Code,
                token.ExpiresAtUtc);
            StatusSummary = publishResult.IsSuccess
                ? $"Single-use pairing code {token.Code} published to Signalling ({token.ExpirySummary})."
                : publishResult.Message;
            AddLog("Pairing", StatusSummary);
        }
        else
        {
            StatusSummary = $"Generated single-use pairing code {token.Code} ({token.ExpirySummary}). Start Sharing to accept pairing requests.";
            AddLog("Pairing", StatusSummary);
        }
    }

    private void ExecuteCopyPairingCode()
    {
        if (!HasActivePairingToken)
        {
            return;
        }

        try
        {
            _copyToClipboard(ActivePairingToken!.Code);
            IsPairingCodeCopied = true;
            StatusSummary = "One-time pairing code copied to clipboard.";
            AddLog("Pairing", "Copied one-time pairing code to clipboard.");
        }
        catch (Exception ex)
        {
            StatusSummary = $"Unable to copy pairing code: {ex.Message}";
        }
    }

    private async void ExecuteCancelPairingCode()
    {
        if (ActivePairingToken is null)
        {
            return;
        }

        ActivePairingToken = ActivePairingToken with { Status = PairingCodeStatus.Cancelled };
        IsPairingCodeCopied = false;
        await Workspace.RecordAuditAsync("PairingCodeCancelled", "Info", null, true, "Cancelled active single-use pairing token.");

        if (IsSharing)
        {
            await Workspace.AuthClient.PublishPairingCodeAsync(Workspace.SignallingUrl, SessionId, null, null);
        }

        StatusSummary = "Cancelled active one-time pairing token.";
        AddLog("Pairing", StatusSummary);
    }

    private async void ExecuteStartSharing()
    {
        if (!await Workspace.RegisterDeviceAsync())
        {
            ConnectionStatus = ConnectionStatus.Error;
            return;
        }

        var tokenToPublish = HasActivePairingToken && !ActivePairingToken!.IsExpired(DateTimeOffset.UtcNow)
            ? ActivePairingToken
            : null;

        foreach (var revokedDevice in Workspace.TrustedDevices.Where(d => d.TrustState == DeviceTrustState.Revoked))
        {
            await Workspace.AuthClient.RevokeDeviceAsync(Workspace.SignallingUrl, "global", revokedDevice.DeviceId);
        }

        var openResult = await Workspace.AuthClient.OpenHostSessionAsync(
            Workspace.SignallingUrl,
            SessionId,
            tokenToPublish?.Code,
            tokenToPublish?.ExpiresAtUtc);

        if (!openResult.IsSuccess)
        {
            ConnectionStatus = ConnectionStatus.Error;
            StatusSummary = openResult.Message;
            AddLog("Auth", openResult.Message);
            await Workspace.RecordAuditAsync("HostSessionOpenFailed", "Warning", null, false, openResult.Message);
            return;
        }

        OnPropertyChanged(nameof(IsBackendConnected));
        IsSharing = true;
        ConnectionStatus = ConnectionStatus.Ready;
        StatusSummary = openResult.Message;
        AddLog("Session", openResult.Message);
        await Workspace.RecordAuditAsync("HostSessionOpened", "Info", null, true, $"Opened authenticated Host session {SessionId}.");

        StartPollingPendingRequests();
    }

    private async void ExecuteStopSharing()
    {
        await CleanupSessionAsync(SessionOutcome.Completed, ConnectionStatus.Offline, "Host stopped sharing.", notifyServer: IsSharing);
    }

    private async void ExecuteTerminateSession()
    {
        await CleanupSessionAsync(
            SessionOutcome.TerminatedByHost,
            ConnectionStatus.Terminated,
            "Session terminated immediately by Host. Fresh approval is required for any new session.",
            notifyServer: true);
        await Workspace.RecordAuditAsync("SessionTerminated", "Warning", null, true, StatusSummary);
    }

    private async Task CleanupSessionAsync(SessionOutcome outcome, ConnectionStatus targetStatus, string statusMessage, bool notifyServer)
    {
        StopWebRtcStreaming();
        StopPolling();

        if (notifyServer)
        {
            try
            {
                await Workspace.AuthClient.TerminateSessionAsync(Workspace.SignallingUrl, SessionId);
            }
            catch
            {
                // Best-effort notification during cleanup.
            }
        }

        await RecordSessionEndedIfActiveAsync(outcome, statusMessage);
        _permissionManager.EndSession();
        _activeControllerDeviceId = null;
        _reconnectAttempts = 0;
        IsSharing = false;
        IsSessionActive = false;
        ConnectedDevice = null;
        PendingRequest = null;
        PendingControlRequest = null;
        SandboxActivitySummary = "Simulated assistance sandbox inactive (View Only).";
        ConnectionStatus = targetStatus;
        MeasuredStreamingSummary = statusMessage;
        StatusSummary = statusMessage;
        SampleIdlePerformance();
        AddLog("Session", statusMessage);
    }

    private async void ExecuteApproveRequest()
    {
        if (PendingRequest is null)
        {
            return;
        }

        var req = PendingRequest;
        var grantSimulatedControl = AllowControlOnApprove;

        var decisionResult = await Workspace.AuthClient.RespondToRequestAsync(
            Workspace.SignallingUrl,
            SessionId,
            req.RequestId,
            approve: true,
            allowRemoteControl: grantSimulatedControl,
            persistTrustedDevice: true);

        if (!decisionResult.IsSuccess)
        {
            StatusSummary = decisionResult.Message;
            AddLog("Consent", decisionResult.Message);
            return;
        }

        PendingRequest = null;
        PendingControlRequest = null;
        if (req.PairingVerified && HasActivePairingToken)
        {
            ActivePairingToken = ActivePairingToken! with { Status = PairingCodeStatus.Used };
        }

        _activeControllerDeviceId = req.ControllerDeviceId;
        _reconnectAttempts = 0;
        _permissionManager.BeginAuthorizedSession(SessionId, req.ControllerDeviceId, grantSimulatedControl);
        _activeSessionStartedUtc = DateTimeOffset.UtcNow;

        var grantedPermission = grantSimulatedControl ? RemoteControlPermission.Granted : RemoteControlPermission.ViewOnly;
        ConnectedDevice = new ConnectedDeviceInfo(
            req.ControllerDeviceName,
            req.ControllerPlatform,
            TransportPath.None,
            DateTimeOffset.UtcNow,
            grantedPermission);

        if (!string.IsNullOrWhiteSpace(req.ControllerDeviceId))
        {
            await Workspace.SaveTrustedDeviceAsync(new TrustedDevice(
                req.ControllerDeviceId,
                req.ControllerDeviceName,
                req.ControllerPlatform,
                req.ControllerThumbprint,
                DeviceTrustState.Trusted,
                DeviceOnlineStatus.InSession,
                AllowViewScreen: true,
                AllowRemoteInput: grantSimulatedControl,
                PairedAtUtc: DateTimeOffset.UtcNow,
                LastSeenAtUtc: DateTimeOffset.UtcNow));
        }

        IsSessionActive = true;
        ConnectionStatus = ConnectionStatus.Connected;
        SandboxActivitySummary = grantSimulatedControl
            ? "Simulated sandbox permission active (isolated canvas only — no OS input)."
            : "Simulated assistance sandbox inactive (View Only).";
        StatusSummary = $"Approved {req.ControllerDeviceName} ({ActivePermissionText}). Establishing WebRTC stream...";
        MeasuredStreamingSummary = "Negotiating WebRTC ICE / DTLS...";
        AddLog("Consent", $"Approved {req.ControllerDeviceName} ({ActivePermissionText}).");
        await Workspace.RecordAuditAsync("SessionApproved", "Info", req.ControllerDeviceId, true, $"Host approved {req.ControllerDeviceName} ({ActivePermissionText}).");

        await StartWebRtcStreamingAsync(req.ControllerDeviceId);
    }

    private async void ExecuteDenyRequest()
    {
        if (PendingRequest is null)
        {
            return;
        }

        var req = PendingRequest;
        await Workspace.AuthClient.RespondToRequestAsync(
            Workspace.SignallingUrl,
            SessionId,
            req.RequestId,
            approve: false,
            allowRemoteControl: false,
            persistTrustedDevice: false);

        PendingRequest = null;
        ConnectionStatus = IsSharing ? ConnectionStatus.Ready : ConnectionStatus.Offline;
        StatusSummary = $"Denied connection request from {req.ControllerDeviceName}.";
        AddLog("Consent", StatusSummary);
        await Workspace.RecordAuditAsync("SessionDenied", "Warning", req.ControllerDeviceId, true, StatusSummary);
    }

    private async void ExecuteRevokeRemoteControl()
    {
        if (!string.IsNullOrWhiteSpace(_activeControllerDeviceId))
        {
            await Workspace.AuthClient.DecideSimulatedControlAsync(Workspace.SignallingUrl, SessionId, _activeControllerDeviceId, grantControl: false);
        }

        var result = await Workspace.AuthClient.RevokeControlAsync(Workspace.SignallingUrl, SessionId);
        _permissionManager.RevokeRemoteControl();
        PendingControlRequest = null;
        if (ConnectedDevice is not null)
        {
            ConnectedDevice = ConnectedDevice with { Permission = RemoteControlPermission.Revoked };
        }

        SandboxActivitySummary = "Simulated assistance withdrawn by Host (View Only).";
        StatusSummary = result.IsSuccess ? "Simulated assistance withdrawn (View Only)." : "Simulated assistance withdrawn locally.";
        AddLog("Security", StatusSummary);
        await Workspace.RecordAuditAsync("ControlRevoked", "Warning", _permissionManager.PeerDeviceId, true, StatusSummary);
    }

    private async void ExecuteGrantSimulatedControl()
    {
        if (PendingControlRequest is null)
        {
            return;
        }

        var req = PendingControlRequest;
        var res = await Workspace.AuthClient.DecideSimulatedControlAsync(Workspace.SignallingUrl, SessionId, req.ControllerDeviceId, grantControl: true);
        PendingControlRequest = null;
        if (!res.IsSuccess)
        {
            StatusSummary = res.Message;
            AddLog("Consent", res.Message);
            return;
        }

        _permissionManager.GrantRemoteControl();
        if (ConnectedDevice is not null)
        {
            ConnectedDevice = ConnectedDevice with { Permission = RemoteControlPermission.Granted };
        }

        SandboxActivitySummary = "Simulated assistance granted (isolated sandbox — no OS input).";
        StatusSummary = res.Message;
        AddLog("Consent", res.Message);
        await Workspace.RecordAuditAsync("SimulatedControlGranted", "Info", req.ControllerDeviceId, true, res.Message);
    }

    private async void ExecuteDenySimulatedControl()
    {
        if (PendingControlRequest is null)
        {
            return;
        }

        var req = PendingControlRequest;
        var res = await Workspace.AuthClient.DecideSimulatedControlAsync(Workspace.SignallingUrl, SessionId, req.ControllerDeviceId, grantControl: false);
        PendingControlRequest = null;
        _permissionManager.RevokeRemoteControl();
        if (ConnectedDevice is not null)
        {
            ConnectedDevice = ConnectedDevice with { Permission = RemoteControlPermission.Revoked };
        }

        SandboxActivitySummary = "Simulated assistance request denied (View Only).";
        StatusSummary = res.IsSuccess ? res.Message : "Denied simulated assistance request.";
        AddLog("Consent", StatusSummary);
        await Workspace.RecordAuditAsync("SimulatedControlDenied", "Warning", req.ControllerDeviceId, true, StatusSummary);
    }

    private async Task HandleDeviceRevokedAsync(string targetDeviceId)
    {
        var scope = IsSharing ? SessionId : "global";
        await Workspace.AuthClient.RevokeDeviceAsync(Workspace.SignallingUrl, scope, targetDeviceId);

        if (_permissionManager.IsSessionActive &&
            string.Equals(_permissionManager.PeerDeviceId, targetDeviceId, StringComparison.OrdinalIgnoreCase))
        {
            StopWebRtcStreaming();
            await RecordSessionEndedIfActiveAsync(SessionOutcome.TerminatedByHost, $"Revoked active device {targetDeviceId}.");
            _permissionManager.EndSession();
            _activeControllerDeviceId = null;
            IsSessionActive = false;
            ConnectedDevice = null;
            MeasuredStreamingSummary = "Stopped — Controller authorization revoked.";
            StatusSummary = "Active Controller revoked. Screen sharing stopped immediately.";
            ConnectionStatus = IsSharing ? ConnectionStatus.Ready : ConnectionStatus.Terminated;
        }
    }

    private async Task StartWebRtcStreamingAsync(string controllerDeviceId)
    {
        StopWebRtcStreaming();
        _streamingCts = new CancellationTokenSource();
        var ct = _streamingCts.Token;

        var rtc = new WebRtcScreenSession(Workspace.ConnectivitySettings, isOfferer: true);
        _webRtcSession = rtc;

        rtc.OnLocalSdpReady += async sdpJson =>
        {
            if (!ct.IsCancellationRequested)
            {
                await Workspace.AuthClient.SendWebRtcSignalAsync(Workspace.SignallingUrl, SessionId, controllerDeviceId, "offer", sdpJson, ct);
            }
        };

        rtc.OnLocalIceCandidate += async iceJson =>
        {
            if (!ct.IsCancellationRequested)
            {
                await Workspace.AuthClient.SendWebRtcSignalAsync(Workspace.SignallingUrl, SessionId, controllerDeviceId, "ice", iceJson, ct);
            }
        };

        rtc.OnIceConnectionStateChanged += state =>
        {
            Dispatch(() =>
            {
                AddLog("WebRTC", $"ICE state: {state}");
                if (state == SIPSorcery.Net.RTCIceConnectionState.connected)
                {
                    _reconnectAttempts = 0;
                    ConnectionStatus = ConnectionStatus.Connected;
                    StatusSummary = "Encrypted WebRTC screen sharing active.";
                }
                else if (state == SIPSorcery.Net.RTCIceConnectionState.disconnected && IsSessionActive)
                {
                    ConnectionStatus = ConnectionStatus.Reconnecting;
                    StatusSummary = "Temporary network interruption detected — attempting recovery...";
                    MeasuredStreamingSummary = "Reconnecting WebRTC peer...";
                }
                else if (state == SIPSorcery.Net.RTCIceConnectionState.failed && IsSessionActive)
                {
                    _ = AttemptWebRtcRecoveryAsync("WebRTC ICE connection failed");
                }
            });
        };

        rtc.OnMetricsMeasured += metrics =>
        {
            Dispatch(() =>
            {
                var fpsText = metrics.FramesPerSecond is double f ? $"{f:F1} fps" : "-- fps";
                var mbpsText = metrics.BitrateMbps is double b ? $"{b:F2} Mbps" : "-- Mbps";
                MeasuredStreamingSummary = $"{fpsText} • {mbpsText} • {metrics.VideoResolution} • Drop {metrics.FramesDropped}";
                PerformanceDiagnosticsSummary =
                    $"CPU: {metrics.ProcessCpuPercent:F1}% • RAM: {metrics.ProcessMemoryMb:F0} MB • Encode: {metrics.EncodeMs:F1} ms • Buffer: {metrics.BufferKilobytes:F0} KB • Dropped: {metrics.FramesDropped}";

                if (ConnectedDevice is not null && ConnectedDevice.TransportPath != metrics.TransportPath)
                {
                    ConnectedDevice = ConnectedDevice with { TransportPath = metrics.TransportPath };
                }
            });
        };

        rtc.OnSimulatedSandboxEventReceived += sandboxEvent =>
        {
            Dispatch(() =>
            {
                if (_permissionManager.ActivePermission != RemoteControlPermission.Granted)
                {
                    AddLog("Security", $"Blocked unpermitted sandbox event ({sandboxEvent.EventKind}).");
                    return;
                }

                SandboxActivitySummary = $"Sandbox {sandboxEvent.EventKind} @ ({sandboxEvent.CanvasX}, {sandboxEvent.CanvasY}) {sandboxEvent.Detail}";
            });
        };

        await rtc.CreateAndStartOfferAsync();
        _ = PollSignalsLoopAsync(rtc, ct);
        _ = CaptureAndStreamLoopAsync(rtc, ct);
    }

    private async Task AttemptWebRtcRecoveryAsync(string reason)
    {
        if (!IsSessionActive || string.IsNullOrWhiteSpace(_activeControllerDeviceId))
        {
            return;
        }

        if (_reconnectAttempts >= MaxWebRtcReconnectAttempts)
        {
            await CleanupSessionAsync(
                SessionOutcome.Failed,
                ConnectionStatus.Error,
                $"{reason}. Automatic recovery failed after {MaxWebRtcReconnectAttempts} attempts — verify UDP/TURN configuration.",
                notifyServer: true);
            return;
        }

        _reconnectAttempts++;
        ConnectionStatus = ConnectionStatus.Reconnecting;
        StatusSummary = $"{reason} — reconnecting ({_reconnectAttempts}/{MaxWebRtcReconnectAttempts})...";
        AddLog("Recovery", StatusSummary);
        await Workspace.RecordAuditAsync("WebRtcReconnectAttempt", "Warning", _activeControllerDeviceId, false, StatusSummary);

        await StartWebRtcStreamingAsync(_activeControllerDeviceId);
    }

    private void StopWebRtcStreaming()
    {
        _streamingCts?.Cancel();
        _streamingCts?.Dispose();
        _streamingCts = null;

        _webRtcSession?.Dispose();
        _webRtcSession = null;
    }

    private async Task PollSignalsLoopAsync(WebRtcScreenSession rtc, CancellationToken ct)
    {
        var consecutiveErrors = 0;
        var cycle = 0;
        try
        {
            while (!ct.IsCancellationRequested && IsSessionActive)
            {
                cycle++;
                if (cycle % 3 == 0 && PendingControlRequest is null && ActivePermission != RemoteControlPermission.Granted)
                {
                    var ctrlPoll = await Workspace.AuthClient.PollPendingControlRequestAsync(Workspace.SignallingUrl, SessionId, ct);
                    if (ctrlPoll.IsSuccess && ctrlPoll.Data is not null)
                    {
                        Dispatch(() =>
                        {
                            PendingControlRequest = ctrlPoll.Data;
                            StatusSummary = $"{ctrlPoll.Data.ControllerDeviceName} requested simulated remote assistance (sandbox only).";
                            AddLog("Consent", StatusSummary);
                        });
                    }
                }

                var poll = await Workspace.AuthClient.PollWebRtcSignalsAsync(Workspace.SignallingUrl, SessionId, _lastSignalSequenceId, ct);
                if (poll.IsSuccess && poll.Data is not null)
                {
                    consecutiveErrors = 0;
                    foreach (var sig in poll.Data)
                    {
                        _lastSignalSequenceId = Math.Max(_lastSignalSequenceId, sig.SequenceId);
                        if (string.Equals(sig.SignalType, "answer", StringComparison.OrdinalIgnoreCase))
                        {
                            await rtc.HandleRemoteSdpAsync(sig.Payload);
                        }
                        else if (string.Equals(sig.SignalType, "ice", StringComparison.OrdinalIgnoreCase))
                        {
                            rtc.AddRemoteIceCandidate(sig.Payload);
                        }
                    }
                }
                else if (poll.StatusCode is 403 or 404)
                {
                    Dispatch(() => _ = CleanupSessionAsync(SessionOutcome.TerminatedByHost, ConnectionStatus.Terminated, poll.Message, notifyServer: false));
                    break;
                }
                else if (!poll.IsSuccess)
                {
                    consecutiveErrors++;
                    if (consecutiveErrors == 2)
                    {
                        Dispatch(() =>
                        {
                            ConnectionStatus = ConnectionStatus.Reconnecting;
                            StatusSummary = "Signalling connection interrupted — retrying...";
                        });
                    }
                    else if (consecutiveErrors >= MaxTransientPollFailures)
                    {
                        Dispatch(() => _ = CleanupSessionAsync(
                            SessionOutcome.Failed,
                            ConnectionStatus.Error,
                            $"Lost connection to Signalling server: {poll.Message}",
                            notifyServer: false));
                        break;
                    }
                }

                await Task.Delay(TimeSpan.FromMilliseconds(350), ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on stop/terminate.
        }
        catch (Exception ex)
        {
            Dispatch(() => AddLog("WebRTC", $"Signalling error: {ex.Message}"));
        }
    }

    private async Task CaptureAndStreamLoopAsync(WebRtcScreenSession rtc, CancellationToken ct)
    {
        var adaptiveQuality = ComputeTargetJpegQuality();
        var startedUtc = DateTimeOffset.UtcNow;
        string? lastCaptureError = null;

        try
        {
            while (!ct.IsCancellationRequested && IsSessionActive)
            {
                if (!rtc.IsScreenChannelOpen)
                {
                    if (DateTimeOffset.UtcNow - startedUtc > WebRtcHandshakeTimeout)
                    {
                        Dispatch(() => _ = AttemptWebRtcRecoveryAsync("WebRTC handshake timed out"));
                        break;
                    }

                    await Task.Delay(50, ct);
                    continue;
                }

                if (rtc.HasBackpressure)
                {
                    adaptiveQuality = Math.Max(40, adaptiveQuality - 8);
                    await Task.Delay(40, ct);
                    continue;
                }

                var targetQuality = ComputeTargetJpegQuality();
                if (adaptiveQuality < targetQuality)
                {
                    adaptiveQuality = Math.Min(targetQuality, adaptiveQuality + 2);
                }

                var frame = WindowsScreenCaptureService.CapturePrimaryScreenJpeg(
                    QualitySettings.ResolutionScalePercent,
                    adaptiveQuality,
                    out var captureError);

                if (frame is null)
                {
                    if (!string.IsNullOrEmpty(captureError) && !string.Equals(lastCaptureError, captureError, StringComparison.Ordinal))
                    {
                        lastCaptureError = captureError;
                        Dispatch(() =>
                        {
                            StatusSummary = captureError;
                            MeasuredStreamingSummary = captureError;
                            AddLog("Capture", captureError);
                        });
                    }

                    await Task.Delay(250, ct);
                    continue;
                }

                lastCaptureError = null;
                rtc.TrySendFrame(frame.JpegBytes, frame.Width, frame.Height, frame.EncodeMs);

                var intervalMs = Math.Max(16, 1000 / Math.Clamp(QualitySettings.TargetFps, 10, 60));
                await Task.Delay(intervalMs, ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on stop/terminate.
        }
        catch (Exception ex)
        {
            Dispatch(() =>
            {
                StatusSummary = $"Screen streaming stopped: {ex.Message}";
                AddLog("Capture", StatusSummary);
            });
        }
    }

    private int ComputeTargetJpegQuality() =>
        Math.Clamp(42 + (QualitySettings.MaxBitrateMbps * 2), 45, 86);

    private void SampleIdlePerformance()
    {
        var perf = _idlePerfSampler.Sample();
        PerformanceDiagnosticsSummary = $"CPU: {perf.CpuPercent:F1}% • RAM: {perf.WorkingSetMb:F0} MB (Heap {perf.ManagedHeapMb:F0} MB) • Idle";
    }

    private void StartPollingPendingRequests()
    {
        StopPolling();
        _pollingCts = new CancellationTokenSource();
        var ct = _pollingCts.Token;
        _ = PollLoopAsync(ct);
    }

    private void StopPolling()
    {
        _pollingCts?.Cancel();
        _pollingCts?.Dispose();
        _pollingCts = null;
    }

    private async Task PollLoopAsync(CancellationToken ct)
    {
        var consecutiveErrors = 0;
        try
        {
            while (!ct.IsCancellationRequested && IsSharing)
            {
                if (PendingRequest is null && !IsSessionActive)
                {
                    var poll = await Workspace.AuthClient.PollPendingApprovalsAsync(Workspace.SignallingUrl, SessionId, ct);
                    if (poll.IsSuccess)
                    {
                        consecutiveErrors = 0;
                        if (ConnectionStatus == ConnectionStatus.Reconnecting)
                        {
                            Dispatch(() =>
                            {
                                ConnectionStatus = ConnectionStatus.Ready;
                                StatusSummary = $"Signalling reconnected. Host session {SessionId} is ready.";
                            });
                        }

                        if (poll.Data is { Count: > 0 })
                        {
                            var dto = poll.Data[0];
                            var isLocallyRevoked = Workspace.TrustedDevices.Any(d =>
                                string.Equals(d.DeviceId, dto.ControllerDeviceId, StringComparison.OrdinalIgnoreCase) &&
                                d.TrustState == DeviceTrustState.Revoked);

                            if (isLocallyRevoked)
                            {
                                await Workspace.AuthClient.RevokeDeviceAsync(Workspace.SignallingUrl, SessionId, dto.ControllerDeviceId, ct);
                                await Workspace.RecordAuditAsync("RevokedDeviceBlocked", "Warning", dto.ControllerDeviceId, true, $"Blocked revoked device {dto.ControllerDeviceName}.", ct);
                                Dispatch(() => AddLog("Security", $"Automatically blocked revoked device {dto.ControllerDeviceName}."));
                            }
                            else
                            {
                                var thumbShort = dto.ControllerThumbprint.Length >= 12 ? dto.ControllerThumbprint[..12] : dto.ControllerThumbprint;
                                var summary = $"{dto.ControllerPlatform} • Key {thumbShort} • " +
                                              (dto.PairingCodeVerified ? "Single-use pairing code verified" : "Session ID auth request");

                                Dispatch(() =>
                                {
                                    PendingRequest = new IncomingConnectionRequest(
                                        dto.RequestId,
                                        dto.ControllerDeviceName,
                                        dto.ControllerPlatform,
                                        summary,
                                        dto.RequestedRemoteControl,
                                        dto.RequestedAtUtc,
                                        dto.ControllerDeviceId,
                                        dto.ControllerThumbprint,
                                        dto.PairingCodeVerified,
                                        dto.IsTrustedDevice);

                                    ConnectionStatus = ConnectionStatus.AwaitingApproval;
                                    StatusSummary = $"Incoming authenticated request from {dto.ControllerDeviceName}. Explicit approval required.";
                                    AddLog("Consent", StatusSummary);
                                });
                            }
                        }
                    }
                    else
                    {
                        consecutiveErrors++;
                        if (consecutiveErrors == 2)
                        {
                            Dispatch(() =>
                            {
                                ConnectionStatus = ConnectionStatus.Reconnecting;
                                StatusSummary = "Temporary Signalling interruption — retrying...";
                            });
                        }
                        else if (consecutiveErrors >= MaxTransientPollFailures)
                        {
                            Dispatch(() => _ = CleanupSessionAsync(
                                SessionOutcome.Failed,
                                ConnectionStatus.Error,
                                $"Signalling unreachable: {poll.Message}",
                                notifyServer: false));
                            break;
                        }
                    }
                }

                await Task.Delay(TimeSpan.FromMilliseconds(1500), ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected on stop/terminate.
        }
    }

    private async Task RecordSessionEndedIfActiveAsync(SessionOutcome outcome, string notes)
    {
        if (ConnectedDevice is null || _activeSessionStartedUtc is null)
        {
            return;
        }

        await Workspace.AddSessionHistoryAsync(new SessionHistoryRecord(
            Guid.NewGuid().ToString("N"),
            ConnectedDevice.DeviceName,
            _permissionManager.PeerDeviceId ?? string.Empty,
            _activeSessionStartedUtc.Value,
            DateTimeOffset.UtcNow,
            outcome,
            _permissionManager.ActivePermission,
            notes));

        _activeSessionStartedUtc = null;
    }

    private void RaiseCommandStates()
    {
        RegenerateSessionIdCommand.RaiseCanExecuteChanged();
        StartSharingCommand.RaiseCanExecuteChanged();
        StopSharingCommand.RaiseCanExecuteChanged();
        TerminateSessionCommand.RaiseCanExecuteChanged();
        ApproveRequestCommand.RaiseCanExecuteChanged();
        DenyRequestCommand.RaiseCanExecuteChanged();
        RevokeRemoteControlCommand.RaiseCanExecuteChanged();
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
        StopWebRtcStreaming();
        StopPolling();
        if (IsSharing)
        {
            try
            {
                Task.Run(() => Workspace.AuthClient.TerminateSessionAsync(Workspace.SignallingUrl, SessionId))
                    .Wait(TimeSpan.FromSeconds(2));
            }
            catch
            {
                // Ignore best-effort shutdown error.
            }
        }

        Workspace.Dispose();
    }
}
