// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-02.

using System.Runtime.InteropServices.JavaScript;
using System.Runtime.Versioning;

namespace MNVTEngine.Platform.Web;

/// <summary>The calls into wwwroot/mnvt-web.js, imported as <see cref="Module"/>.</summary>
[SupportedOSPlatform("browser")]
internal static partial class WebInterop
{
    public const string Module = "mnvt-web";

    /// <summary>Hooks the DOM events; <paramref name="keyCodes"/> are the KeyboardEvent.code of each <see cref="Key"/> by value ("" for none).</summary>
    [JSImport("init", Module)]
    public static partial bool Init(string canvasId, string[] keyCodes);

    /// <summary>Writes the header and the queued events (see <see cref="WebEvents"/>); returns the Int32 words written.</summary>
    [JSImport("drain", Module)]
    public static partial int Drain([JSMarshalAs<JSType.MemoryView>] Span<byte> destination);

    [JSImport("start", Module)]
    public static partial void Start([JSMarshalAs<JSType.Function<JSType.Number>>] Action<double> frame);

    [JSImport("stop", Module)]
    public static partial void Stop();

    [JSImport("setTitle", Module)]
    public static partial void SetTitle(string title);

    [JSImport("setFullscreen", Module)]
    public static partial void SetFullscreen(bool on);

    [JSImport("setSize", Module)]
    public static partial void SetSize(int width, int height);

    /// <summary>A focused text field wants typing: the next touch on the canvas focuses the hidden input that opens a phone's keyboard.</summary>
    [JSImport("setTextEntry", Module)]
    public static partial void SetTextEntry(bool on);

    [JSImport("clipboard", Module)]
    public static partial string? Clipboard();

    [JSImport("setClipboard", Module)]
    public static partial void SetClipboard(string text);
}
