// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using Refit;

namespace SafeSign.Providers.Shared;

/// <summary>Builds source-generated Refit clients and unwraps provider responses.</summary>
public static class ProviderHttp
{
    /// <summary>Gets the PKCS #12 key storage flags supported on the current operating system.</summary>
    public static X509KeyStorageFlags Pkcs12StorageFlags => GetKeyStorageFlags(OperatingSystem.IsMacOS());

    /// <summary>Creates <see cref="RefitSettings"/> configured with a source-generated JSON serializer context.</summary>
    /// <param name="context">The source-generated JSON serializer context.</param>
    /// <param name="baseSettings">Optional base Refit settings (for example from <c>StubHttp.ToSettings()</c>).</param>
    /// <returns>The configured <see cref="RefitSettings"/>.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static RefitSettings CreateSettings(JsonSerializerContext context, RefitSettings? baseSettings) =>
        CreateSettings(context, baseSettings, clientCertFile: null, clientCertPassword: null);

    /// <summary>Creates <see cref="RefitSettings"/> configured with a source-generated JSON serializer context and an optional mTLS client certificate.</summary>
    /// <param name="context">The source-generated JSON serializer context.</param>
    /// <param name="baseSettings">Optional base Refit settings (for example from <c>StubHttp.ToSettings()</c>).</param>
    /// <param name="clientCertFile">An optional PKCS #12 (<c>.p12</c>/<c>.pfx</c>) client certificate file for mutual TLS.</param>
    /// <param name="clientCertPassword">The optional password for <paramref name="clientCertFile"/>.</param>
    /// <returns>The configured <see cref="RefitSettings"/>.</returns>
    public static RefitSettings CreateSettings(
        JsonSerializerContext context,
        RefitSettings? baseSettings,
        string? clientCertFile,
        string? clientCertPassword)
    {
        ArgumentNullException.ThrowIfNull(context);
        var serializer = new SystemTextJsonContentSerializer(context.Options);
        var handlerFactory = baseSettings?.HttpMessageHandlerFactory
            ?? (clientCertFile is { Length: > 0 }
                ? () => CreateClientCertificateHandler(clientCertFile, clientCertPassword)
                : static () => new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false });

        return new(serializer) { UrlResolution = UrlResolutionMode.Rfc3986, HttpMessageHandlerFactory = () => new ProviderResponseLimitHandler(handlerFactory()) };
    }

    /// <summary>Gets the scheme and authority portion of <paramref name="endpoint"/>.</summary>
    /// <param name="endpoint">The service endpoint URI.</param>
    /// <returns>The scheme and authority URL string.</returns>
    public static string Authority(Uri endpoint)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        return endpoint.GetLeftPart(UriPartial.Authority);
    }

    /// <summary>Wraps bytes in content with an exact media type and no parameters.</summary>
    /// <param name="body">The body.</param>
    /// <param name="mediaType">The media type.</param>
    /// <returns>The content.</returns>
    public static ByteArrayContent Bytes(byte[] body, string mediaType)
    {
        ArgumentNullException.ThrowIfNull(body);
        ArgumentException.ThrowIfNullOrEmpty(mediaType);
        ByteArrayContent content = new(body);
        content.Headers.ContentType = new(mediaType);
        return content;
    }

    /// <summary>Unwraps a typed Refit <see cref="IApiResponse{T}"/> or throws a <see cref="ProviderRequestException"/>.</summary>
    /// <typeparam name="T">The response model type.</typeparam>
    /// <param name="response">The Refit response.</param>
    /// <param name="operation">A description of the operation for error messages.</param>
    /// <returns>The deserialized response content.</returns>
    /// <exception cref="ProviderRequestException">The service returned an error status or an empty body.</exception>
    public static T Unwrap<T>(IApiResponse<T> response, string operation)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (response.IsSuccessfulWithContent)
        {
            return response.Content;
        }

        if (response.HasResponseError(out var responseError))
        {
            throw new ProviderRequestException(
                DescribeFailure(operation, responseError.StatusCode),
                responseError.StatusCode,
                responseError);
        }

        if (response.HasRequestError(out var requestError))
        {
            if (requestError.InnerException is ProviderRequestException limit)
            {
                throw new ProviderRequestException(limit.Message, requestError);
            }

            throw new ProviderRequestException(
                $"{operation} received no response. Check the provider endpoint and network connection.",
                requestError);
        }

        if (!response.IsSuccessStatusCode && response.StatusCode is { } statusCode)
        {
            throw new ProviderRequestException(
                DescribeFailure(operation, statusCode),
                statusCode);
        }

        return response.Error is { } error
            ? throw new ProviderRequestException($"{operation} returned an empty response.", error)
            : throw new ProviderRequestException($"{operation} returned an empty response.");
    }

    /// <summary>Reads a raw <see cref="HttpResponseMessage"/> and deserializes its JSON body using source-generated metadata.</summary>
    /// <typeparam name="T">The reply type.</typeparam>
    /// <param name="response">The HTTP response message.</param>
    /// <param name="typeInfo">The source-generated JSON type info.</param>
    /// <param name="operation">A description of the operation for error messages.</param>
    /// <param name="cancellationToken">Cancels reading the response body.</param>
    /// <returns>The deserialized reply.</returns>
    /// <exception cref="ProviderRequestException">The service returned an error or unreadable JSON.</exception>
    public static async ValueTask<T> ReadJsonAsync<T>(
        HttpResponseMessage response,
        JsonTypeInfo<T> typeInfo,
        string operation,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(response);
        ArgumentNullException.ThrowIfNull(typeInfo);
        var body = await ReadBytesAsync(response, operation, cancellationToken).ConfigureAwait(false);
        try
        {
            return JsonSerializer.Deserialize(body, typeInfo)
                ?? throw new ProviderRequestException($"{operation} returned an empty reply.");
        }
        catch (JsonException ex)
        {
            throw new ProviderRequestException($"{operation} returned invalid JSON. Check the provider endpoint.", ex);
        }
    }

    /// <summary>Reads the bytes of a successful <see cref="HttpResponseMessage"/> or throws a <see cref="ProviderRequestException"/>.</summary>
    /// <param name="response">The HTTP response message.</param>
    /// <param name="operation">A description of the operation for error messages.</param>
    /// <param name="cancellationToken">Cancels reading the response body.</param>
    /// <returns>The response body bytes.</returns>
    /// <exception cref="ProviderRequestException">The service returned a non-success status code.</exception>
    public static async ValueTask<byte[]> ReadBytesAsync(
        HttpResponseMessage response,
        string operation,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (!response.IsSuccessStatusCode)
        {
            throw new ProviderRequestException(DescribeFailure(operation, response.StatusCode), response.StatusCode);
        }

        return await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Formats a bearer <c>Authorization</c> header value.</summary>
    /// <param name="token">The access token.</param>
    /// <returns>The formatted <c>Bearer &lt;token&gt;</c> header value.</returns>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static string Bearer(string token) => $"Bearer {token}";

    /// <summary>Selects ephemeral key storage except on macOS, where importing with that flag is unsupported.</summary>
    /// <param name="isMacOS">Whether the import uses the macOS certificate store.</param>
    /// <returns>The PKCS #12 import flags.</returns>
    internal static X509KeyStorageFlags GetKeyStorageFlags(bool isMacOS) =>
        isMacOS ? X509KeyStorageFlags.Exportable : X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet;

    /// <summary>Describes a provider response without quoting remote headers or bodies.</summary>
    /// <param name="operation">The operation name.</param>
    /// <param name="status">The HTTP status returned.</param>
    /// <returns>A user-facing diagnostic.</returns>
    internal static string DescribeFailure(string operation, HttpStatusCode status)
    {
        var guidance = status switch
        {
            HttpStatusCode.Unauthorized => "Check the account credentials or renew the access token.",
            HttpStatusCode.Forbidden => "Check that the account has permission for this operation.",
            HttpStatusCode.NotFound => "Check the endpoint and the configured resource name.",
            HttpStatusCode.TooManyRequests => "The provider is limiting requests. Wait before trying again.",
            HttpStatusCode.ServiceUnavailable => "The provider is unavailable. Try again later.",
            >= HttpStatusCode.OK and < HttpStatusCode.MultipleChoices => "The response could not be read.",
            _ => "The provider could not complete the request.",
        };
        return $"{operation} (HTTP {(int)status}): {guidance}";
    }

    /// <summary>Creates a <see cref="SocketsHttpHandler"/> configured with a PKCS #12 client certificate for mutual TLS.</summary>
    /// <param name="clientCertFile">The PKCS #12 client certificate file path.</param>
    /// <param name="clientCertPassword">The optional password for <paramref name="clientCertFile"/>.</param>
    /// <returns>The configured <see cref="HttpMessageHandler"/>.</returns>
    /// <exception cref="ProviderConfigurationException">The client certificate file does not exist.</exception>
    private static SocketsHttpHandler CreateClientCertificateHandler(string clientCertFile, string? clientCertPassword)
    {
        if (!File.Exists(clientCertFile))
        {
            throw new ProviderConfigurationException($"Client certificate file '{clientCertFile}' does not exist.");
        }

        var cert = X509CertificateLoader.LoadPkcs12FromFile(
            clientCertFile,
            clientCertPassword,
            Pkcs12StorageFlags);
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false };
        handler.SslOptions.ClientCertificates = [cert];
        return handler;
    }
}
