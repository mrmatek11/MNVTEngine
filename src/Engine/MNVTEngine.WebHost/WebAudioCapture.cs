// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.

using System.Runtime.InteropServices;
using System.Runtime.InteropServices.JavaScript;
using MNVTEngine.Audio;

namespace MNVTEngine.WebHost;

/// <summary>
/// The browser's microphone (getUserMedia): one device, the default. The page keeps what was recorded until it is read,
/// on the page's one thread like the speakers. The browser asks the player for permission; until then nothing arrives.
/// </summary>
internal sealed partial class WebAudioCapture : IAudioCapture
{
    private static WebAudioCapture? _open;

    private WebAudioCapture(int sampleRate) => SampleRate = sampleRate;

    public static IAudioCaptureSource Source { get; } = new Microphones();

    public string Name => "Microphone";

    public int SampleRate { get; }

    public bool IsRecording { get; private set; }

    public int Available => _open == this ? CaptureAvailable() : 0;

    public void Start()
    {
        IsRecording = true;
        Record(true);
    }

    public void Stop()
    {
        IsRecording = false;
        Record(false);
    }

    public int Read(Span<short> samples) => _open == this ? CaptureRead(MemoryMarshal.AsBytes(samples)) : 0;

    public void Dispose()
    {
        if (_open == this)
        {
            CaptureClose();
            _open = null;
        }
    }

    [JSImport("captureOpen", "mnvt-host")]
    private static partial int CaptureOpen(int sampleRate);

    [JSImport("captureRecord", "mnvt-host")]
    private static partial void Record(bool on);

    [JSImport("captureAvailable", "mnvt-host")]
    private static partial int CaptureAvailable();

    [JSImport("captureRead", "mnvt-host")]
    private static partial int CaptureRead([JSMarshalAs<JSType.MemoryView>] Span<byte> samples);

    [JSImport("captureClose", "mnvt-host")]
    private static partial void CaptureClose();

    private sealed class Microphones : IAudioCaptureSource
    {
        public IReadOnlyList<string> Devices { get; } = ["Microphone"];

        public IAudioCapture Open(string? device, int sampleRate)
        {
            _open?.Dispose();
            var rate = CaptureOpen(sampleRate);
            if (rate <= 0)
            {
                throw new InvalidOperationException("This browser cannot record sound.");
            }

            return _open = new WebAudioCapture(rate);
        }
    }
}
