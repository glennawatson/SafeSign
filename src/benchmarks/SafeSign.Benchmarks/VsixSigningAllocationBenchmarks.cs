// Copyright (c) Glenn Watson and Contributors. All rights reserved.
// Glenn Watson and Contributors licenses this file to you under the MIT license.
// See the LICENSE file in the project root for full license information.

using System.Diagnostics;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Diagnosers;

namespace SafeSign.Benchmarks;

/// <summary>Traces the allocation sites of VSIX signing with EventPipe. Time these operations with the untraced class.</summary>
[EventPipeProfiler(EventPipeProfile.GcVerbose)]
[DebuggerDisplay("VsixSigningAllocationBenchmarks: {PartCount} parts")]
public class VsixSigningAllocationBenchmarks : VsixSigningBenchmarks;
