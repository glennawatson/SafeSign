// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

namespace SafeSign.Providers.Shared;

/// <summary>Bounds provider replies before Refit reads either the result or the error body.</summary>
/// <param name="innerHandler">The provider transport.</param>
internal sealed class ProviderResponseLimitHandler(HttpMessageHandler innerHandler) : DelegatingHandler(innerHandler)
{
    /// <summary>Allows certificate chains and key listings without buffering an unbounded response.</summary>
    internal const int MaxResponseBytes = 16 * 1024 * 1024;

    /// <inheritdoc/>
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        try
        {
            await response.Content.LoadIntoBufferAsync(MaxResponseBytes, cancellationToken).ConfigureAwait(false);
            return response;
        }
        catch (HttpRequestException ex) when (ex.HttpRequestError == HttpRequestError.ConfigurationLimitExceeded)
        {
            response.Dispose();
            throw new ProviderRequestException("The signing provider reply exceeds the 16 MiB limit. Check the provider endpoint.", ex);
        }
        catch
        {
            response.Dispose();
            throw;
        }
    }
}
