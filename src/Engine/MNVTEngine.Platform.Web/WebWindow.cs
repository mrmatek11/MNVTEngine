// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-02.

using System.Runtime.InteropServices;
using System.Runtime.InteropServices.JavaScript;
using System.Runtime.Versioning;
using MNVTEngine.Core.Timing;

namespace MNVTEngine.Platform.Web;

/// <summary>
/// A canvas on a web page as the game's window. Input comes from DOM events, drained once per frame; the browser's
/// <c>requestAnimationFrame</c> drives the frame loop (<see cref="RunAsync"/> returns at once, the browser calls back). The
/// page owns layout: position, top-most, icon, size limits and resizability are the page's, and setting them does nothing.
/// </summary>
[SupportedOSPlatform("browser")]
public sealed class WebWindow : IGameWindow
{
    private readonly byte[] _events = new byte[(WebEvents.HeaderWords + (3 * 1024)) * 4];
    private IGameLoop? _game;
    private GameFrames? _frames;
    private TaskCompletionSource? _closed;
    private string _title;
    private bool _fullscreen;

    /// <summary>Hooks the canvas's events; wwwroot/mnvt-web.js must be imported (<see cref="ImportAsync"/>).</summary>
    /// <exception cref="InvalidOperationException">The page has no element with id <paramref name="canvasId"/>.</exception>
    public WebWindow(string canvasId, GameWindowOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!WebInterop.Init(canvasId, WebEvents.KeyCodes))
        {
            throw new InvalidOperationException($"The page has no canvas with id '{canvasId}'.");
        }

        (CanvasId, Options, _title) = (canvasId, options, options.Title);
        FixedStep = new FixedTimestep(options.FixedTimestep);
        Poll(); // sizes are known before Load
        WebInterop.SetTitle(options.Title);
    }

    /// <summary>Imports wwwroot/mnvt-web.js from <paramref name="moduleUrl"/> (relative to <c>_framework/dotnet.js</c>).</summary>
    public static Task ImportAsync(string moduleUrl = "../mnvt-web.js") => JSHost.ImportAsync(WebInterop.Module, moduleUrl);

    /// <summary>The canvas's element id; the graphics device renders into it.</summary>
    public string CanvasId { get; }

    public InputState Input { get; } = new();

    public GameClock Clock { get; } = new();

    public FixedTimestep FixedStep { get; }

    public GameWindowOptions Options { get; }

    /// <summary>Text the user pasted last (browsers give it only in a paste event), or set from code.</summary>
    public string? ClipboardText
    {
        get => WebInterop.Clipboard();
        set => WebInterop.SetClipboard(value ?? "");
    }

    public int FramebufferWidth { get; private set; }

    public int FramebufferHeight { get; private set; }

    public int WindowWidth { get; private set; }

    public int WindowHeight { get; private set; }

    /// <summary>Not asked: a page cannot ask the game before it closes.</summary>
    public Func<bool>? CloseRequested { get; set; }

    public string Title
    {
        get => _title;
        set => WebInterop.SetTitle(_title = value);
    }

    /// <summary>Windowed, or fullscreen (any other mode). Browsers enter fullscreen only from a click or key press.</summary>
    public WindowMode Mode
    {
        get => _fullscreen ? WindowMode.Fullscreen : WindowMode.Windowed;
        set => WebInterop.SetFullscreen(value != WindowMode.Windowed);
    }

    public bool Resizable { get; set; } = true;

    public bool TopMost { get; set; }

    public (int X, int Y) Position { get; set; }

    /// <summary>
    /// Starts the frame loop: <see cref="IGameLoop.Load"/> now, then a frame on each animation frame. The task completes
    /// after <see cref="Close"/> (and <see cref="IGameLoop.Unload"/>), or faults with the exception a frame threw.
    /// </summary>
    public Task RunAsync(IGameLoop game)
    {
        ArgumentNullException.ThrowIfNull(game);
        if (_game is not null)
        {
            throw new InvalidOperationException("The window is already running.");
        }

        _game = game;
        _frames = new GameFrames(this, game);
        _closed = new TaskCompletionSource();
        game.Load(this);
        WebInterop.Start(Frame);
        return _closed.Task;
    }

    public void Close() => End(null);

    /// <summary>Sets the canvas's CSS size; the page's layout may override it.</summary>
    public void SetSize(int width, int height) => WebInterop.SetSize(width, height);

    public void Center()
    {
    }

    public void SetIcon(IReadOnlyList<WindowIcon> images)
    {
    }

    public void SetSizeLimits(int minWidth, int minHeight, int maxWidth, int maxHeight)
    {
    }

    private void Frame(double nowMilliseconds)
    {
        if (_game is not { } game)
        {
            return;
        }

        try
        {
            Input.BeginFrame();
            var (width, height) = (FramebufferWidth, FramebufferHeight);
            Poll();
            if ((FramebufferWidth, FramebufferHeight) != (width, height) && FramebufferWidth > 0 && FramebufferHeight > 0)
            {
                game.Resize(FramebufferWidth, FramebufferHeight);
            }

            _frames!.Run(nowMilliseconds / 1000.0);
            WebInterop.SetTextEntry(Input.TextEntry); // set after the UI decided this frame; a tap then opens the keyboard
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            End(ex); // as a desktop loop does: unload, then the exception reaches whoever awaits the run
        }
    }

    private void End(Exception? error)
    {
        if (_game is not { } game)
        {
            return;
        }

        WebInterop.Stop();
        _game = null;
        try
        {
            game.Unload();
        }
        finally
        {
            if (error is null)
            {
                _closed!.TrySetResult();
            }
            else
            {
                _closed!.TrySetException(error);
            }
        }
    }

    private void Poll()
    {
        var count = WebInterop.Drain(_events);
        var words = MemoryMarshal.Cast<byte, int>(_events.AsSpan(0, count * 4));
        (FramebufferWidth, FramebufferHeight, WindowWidth, WindowHeight, _fullscreen) = (words[1], words[2], words[3], words[4], words[5] != 0);
        WebEvents.Apply(words, Input);
    }
}
