using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace SecretGate;

internal static class Server
{
    internal const int Port = 47321;
    internal const string Address = "http://127.0.0.1:47321";
    internal static WebApplication Build(Vault vault, int port = Port)
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { Args = [] });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.Limits.MaxRequestBodySize = 1_500_000;
            options.Limits.MaxConcurrentConnections = 16;
            options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
            options.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(15);
            options.Listen(IPAddress.Loopback, port, listen => listen.Protocols = HttpProtocols.Http1);
        });
        var app = builder.Build();
        app.Use(async (context, next) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            context.Response.Headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'";
            if (context.Connection.RemoteIpAddress is not { } ip || !IPAddress.IsLoopback(ip) ||
                context.Request.Host.Value != $"127.0.0.1:{port}" || context.Request.Headers.ContainsKey("Origin") ||
                context.Request.Headers["X-SecretGate-Client"] != "1" ||
                context.Request.Headers.ContainsKey("Sec-Fetch-Site"))
            { context.Response.StatusCode = 403; return; }
            if (context.Request.Method is "POST" or "PUT" && !context.Request.HasJsonContentType())
            { context.Response.StatusCode = 415; return; }
            try { await next(context); }
            catch (GateException e)
            { context.Response.StatusCode = e.Status; await context.Response.WriteAsJsonAsync(new { error = e.Message }); }
            catch (Microsoft.AspNetCore.Http.BadHttpRequestException)
            { context.Response.StatusCode = 400; }
            catch (JsonException)
            { context.Response.StatusCode = 400; }
            catch (Exception)
            { context.Response.StatusCode = 500; await context.Response.WriteAsJsonAsync(new { error = "Operation failed. No secret values were logged." }); }
        });
        app.MapGet("/health", () => Results.Json(new { initialized = vault.Initialized, requiresMasterPassword = vault.RequiresMasterPassword }));
        app.MapPost("/v1/unlock", (UnlockRequest request) => Results.Json(vault.Unlock(request)));
        app.MapGet("/v1/status", (HttpContext ctx) => Results.Json(vault.Status(Token(ctx))));
        app.MapPost("/v1/lock", (HttpContext ctx) => { vault.Revoke(Token(ctx)); return Results.NoContent(); });
        app.MapPost("/v1/seal", (HttpContext ctx) => { vault.Seal(Token(ctx)); return Results.NoContent(); });
        app.MapGet("/v1/secrets", (HttpContext ctx) => Results.Json(new { names = vault.List(Token(ctx)) }));
        app.MapGet("/v1/secrets/{name}", (HttpContext ctx, string name) => Results.Json(new { value = vault.Read(Token(ctx), name) }));
        app.MapPut("/v1/secrets/{name}", (HttpContext ctx, string name, SecretRequest body) =>
        { vault.Put(Token(ctx), name, body.Value); return Results.NoContent(); });
        return app;
    }
    private static string Token(HttpContext ctx)
    {
        string value = ctx.Request.Headers.Authorization.ToString();
        return value.StartsWith("Bearer ", StringComparison.Ordinal) ? value[7..] : "";
    }
}
