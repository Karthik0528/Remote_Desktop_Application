using Shared.Enums;
using Shared.Models;

namespace Shared.Services;

/// <summary>
/// Result returned by session lifecycle operations.
/// </summary>
public sealed record SessionActionResult(
    bool IsSuccess,
    string Message,
    bool IsTransportUnavailable = false);

/// <summary>
/// Contract for Host-side signalling, consent workflow, and screen sharing lifecycle (wired in Phases 3-7).
/// </summary>
public interface IHostSessionService
{
    bool IsTransportAvailable { get; }

    Task<SessionActionResult> StartSharingAsync(string sessionId, StreamingQualitySettings quality, CancellationToken cancellationToken = default);
    Task<SessionActionResult> StopSharingAsync(CancellationToken cancellationToken = default);
    Task<SessionActionResult> RespondToRequestAsync(string requestId, bool approve, bool allowRemoteControl, CancellationToken cancellationToken = default);
    Task<SessionActionResult> RevokeRemoteControlAsync(CancellationToken cancellationToken = default);
    Task<SessionActionResult> TerminateSessionAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Contract for Controller-side signalling, connection, and remote control requests (wired in Phases 3-7).
/// </summary>
public interface IControllerSessionService
{
    bool IsTransportAvailable { get; }

    Task<SessionActionResult> ConnectAsync(string sessionId, bool requestRemoteControl, StreamingQualitySettings preferredQuality, CancellationToken cancellationToken = default);
    Task<SessionActionResult> DisconnectAsync(CancellationToken cancellationToken = default);
    Task<SessionActionResult> RequestRemoteControlAsync(CancellationToken cancellationToken = default);
    Task<SessionActionResult> ReleaseRemoteControlAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Phase 2 placeholder implementation that explicitly reports unimplemented transport phases without simulating fake connections.
/// </summary>
public sealed class UnimplementedHostSessionService : IHostSessionService
{
    public bool IsTransportAvailable => false;

    public Task<SessionActionResult> StartSharingAsync(string sessionId, StreamingQualitySettings quality, CancellationToken cancellationToken = default) =>
        Task.FromResult(new SessionActionResult(
            IsSuccess: false,
            Message: "Signalling and screen capture are not active yet (scheduled for Phases 3-5). Local session UI is ready.",
            IsTransportUnavailable: true));

    public Task<SessionActionResult> StopSharingAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new SessionActionResult(true, "Host sharing stopped."));

    public Task<SessionActionResult> RespondToRequestAsync(string requestId, bool approve, bool allowRemoteControl, CancellationToken cancellationToken = default) =>
        Task.FromResult(new SessionActionResult(false, "Signalling transport is not active yet (Phase 4).", IsTransportUnavailable: true));

    public Task<SessionActionResult> RevokeRemoteControlAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new SessionActionResult(true, "Remote control permission set to View Only."));

    public Task<SessionActionResult> TerminateSessionAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new SessionActionResult(true, "Session terminated locally."));
}

/// <summary>
/// Phase 2 placeholder implementation that explicitly reports unimplemented transport phases without simulating fake connections.
/// </summary>
public sealed class UnimplementedControllerSessionService : IControllerSessionService
{
    public bool IsTransportAvailable => false;

    public Task<SessionActionResult> ConnectAsync(string sessionId, bool requestRemoteControl, StreamingQualitySettings preferredQuality, CancellationToken cancellationToken = default) =>
        Task.FromResult(new SessionActionResult(
            IsSuccess: false,
            Message: "Signalling and WebRTC peer connection are not active yet (scheduled for Phases 4-6).",
            IsTransportUnavailable: true));

    public Task<SessionActionResult> DisconnectAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new SessionActionResult(true, "Disconnected."));

    public Task<SessionActionResult> RequestRemoteControlAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new SessionActionResult(false, "Remote assistance signalling is not active yet (Phase 7).", IsTransportUnavailable: true));

    public Task<SessionActionResult> ReleaseRemoteControlAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult(new SessionActionResult(true, "Remote control released."));
}
