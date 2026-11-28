using System.Net;
using Shared.Models;
using Signalling.Data;
using Signalling.Services;

var builder = WebApplication.CreateBuilder(args);

var dbPath = builder.Configuration["Signalling:DatabasePath"];
var allowInsecureLoopbackOnly = builder.Configuration.GetValue("SignallingSecurity:AllowInsecureLoopbackOnly", true);

builder.Services.AddSingleton(_ => new SignallingSqliteStore(dbPath));
builder.Services.AddSingleton<DeviceAuthRegistryService>();

var app = builder.Build();

// Initialize SQLite schema & migrations on startup.
app.Services.GetRequiredService<SignallingSqliteStore>().InitializeAndMigrate();

// Enforce HTTPS for non-loopback requests and attach defensive security headers.
app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["Cache-Control"] = "no-store";

    if (!context.Request.IsHttps)
    {
        var remoteIp = context.Connection.RemoteIpAddress;
        var host = context.Request.Host.Host;
        var isLoopbackHost = string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase) ||
                             string.Equals(host, "127.0.0.1", StringComparison.Ordinal) ||
                             string.Equals(host, "::1", StringComparison.Ordinal);
        var isLoopbackIp = remoteIp is null || IPAddress.IsLoopback(remoteIp);

        if (!allowInsecureLoopbackOnly || !isLoopbackHost || !isLoopbackIp)
        {
            context.Response.StatusCode = StatusCodes.Status426UpgradeRequired;
            await context.Response.WriteAsJsonAsync(new
            {
                message = "HTTPS is required when exposing the Signalling server beyond localhost."
            });
            return;
        }
    }

    await next();
});

app.MapGet("/health", () => Results.Ok(new { status = "healthy", service = "RemoteDesktop.Signalling", storage = "sqlite" }));

app.MapPost("/api/auth/challenge", (AuthChallengeRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.IssueChallenge(request);
    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/devices/register", (DeviceRegistrationRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.RegisterDevice(request);
    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/devices/revoke", (HostSessionControlRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.RevokeDevice(request);
    return result.IsSuccess
        ? Results.Ok(new { message = result.Message })
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/sessions/open", (OpenHostSessionRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.OpenSession(request);
    return result.IsSuccess
        ? Results.Ok(new { sessionId = result.Data, message = result.Message })
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/pairing/publish", (PublishPairingCodeRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.PublishPairingCode(request);
    return result.IsSuccess
        ? Results.Ok(new { message = result.Message })
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/sessions/request", (ControllerAccessRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.RequestAccess(request);
    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapGet("/api/sessions/{sessionId}/pending", (
    string sessionId,
    string hostDeviceId,
    long timestampTicks,
    string signatureBase64,
    DeviceAuthRegistryService registry) =>
{
    var result = registry.GetPendingRequests(
        sessionId,
        hostDeviceId,
        new DateTimeOffset(timestampTicks, TimeSpan.Zero),
        signatureBase64);

    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/sessions/respond", (HostApprovalDecisionRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.RespondToRequest(request);
    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/sessions/revoke-device", (HostSessionControlRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.RevokeDevice(request);
    return result.IsSuccess
        ? Results.Ok(new { message = result.Message })
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/sessions/revoke-control", (HostSessionControlRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.RevokeSessionControl(request);
    return result.IsSuccess
        ? Results.Ok(new { message = result.Message })
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/sessions/terminate", (HostSessionControlRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.TerminateSession(request);
    return result.IsSuccess
        ? Results.Ok(new { message = result.Message })
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapGet("/api/sessions/{sessionId}/requests/{requestId}", (
    string sessionId,
    string requestId,
    string controllerDeviceId,
    long timestampTicks,
    string signatureBase64,
    DeviceAuthRegistryService registry) =>
{
    var result = registry.GetRequestStatus(
        sessionId,
        requestId,
        controllerDeviceId,
        new DateTimeOffset(timestampTicks, TimeSpan.Zero),
        signatureBase64);

    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/devices/heartbeat", (DeviceHeartbeatRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.RecordHeartbeat(request);
    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/devices/statuses", (DeviceStatusQueryRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.QueryDeviceStatuses(request);
    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/sessions/signal", (WebRtcSignalRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.RelaySignal(request);
    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapGet("/api/sessions/{sessionId}/signals", (
    string sessionId,
    string deviceId,
    long afterSequenceId,
    long timestampTicks,
    string signatureBase64,
    DeviceAuthRegistryService registry) =>
{
    var result = registry.PollSignals(
        sessionId,
        deviceId,
        afterSequenceId,
        new DateTimeOffset(timestampTicks, TimeSpan.Zero),
        signatureBase64);

    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/sessions/control-request", (ControllerControlPermissionRequest request, DeviceAuthRegistryService registry) =>
{
    var result = registry.RequestOrReleaseControl(request);
    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapGet("/api/sessions/{sessionId}/control-pending", (
    string sessionId,
    string hostDeviceId,
    long timestampTicks,
    string signatureBase64,
    DeviceAuthRegistryService registry) =>
{
    var result = registry.GetPendingControlRequest(
        sessionId,
        hostDeviceId,
        new DateTimeOffset(timestampTicks, TimeSpan.Zero),
        signatureBase64);

    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.MapPost("/api/sessions/control-decision", (HostControlPermissionDecision request, DeviceAuthRegistryService registry) =>
{
    var result = registry.DecideControlPermission(request);
    return result.IsSuccess
        ? Results.Ok(result.Data)
        : Results.Json(new { message = result.Message }, statusCode: result.StatusCode);
});

app.Run();

public partial class Program { }
