// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Text.Json;
using System.Text.Json.Serialization;

namespace SafeSign.Providers.Tests;

/// <summary>Reads recorded HTTP JSON independently of each provider's request model.</summary>
[JsonSerializable(typeof(JsonElement))]
internal sealed partial class RecordedJsonContext : JsonSerializerContext;
