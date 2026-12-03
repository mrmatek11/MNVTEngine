// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.

using System.Runtime.InteropServices.JavaScript;

namespace MNVTEngine.WebHost;

/// <summary>
/// Keeps the game's local application data (saved settings, accounts) across visits. A browser's file system lives in
/// memory, so the files of the data folder are copied into the page's localStorage every few seconds and written back
/// before the game starts. The browser's <see cref="Environment.SpecialFolder.LocalApplicationData"/> is empty, so a game
/// that combines it with a name writes relative to the current directory: the data folder is made current. Files over <see cref="MaxFileBytes"/> (caches)
/// stay in memory only, and what does not fit the origin's quota is skipped.
/// </summary>
internal static partial class WebStorage
{
    private const int MaxFileBytes = 256 * 1024;
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(2);
    private static readonly Dictionary<string, string> Stored = new(StringComparer.Ordinal);
    private static string _folder = "";
    private static string _prefix = "";
    private static Timer? Saver { get; set; }

    /// <summary>Writes the stored files back, then saves changes periodically. <paramref name="site"/> separates games on one origin.</summary>
    public static void Start(string site)
    {
        _folder = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) is { Length: > 0 } folder ? folder
            : Path.Combine(Environment.GetEnvironmentVariable("HOME") ?? "/home/web_user", ".local", "share");
        Directory.CreateDirectory(_folder);
        Directory.SetCurrentDirectory(_folder);
        _prefix = "mnvt:" + site + ":";
        foreach (var key in StorageKeys(_prefix))
        {
            var relative = key[_prefix.Length..];
            var path = Path.GetFullPath(Path.Combine(_folder, relative));
            if (!path.StartsWith(Path.GetFullPath(_folder) + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                continue;
            }

            var value = StorageGet(key);
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllBytes(path, Convert.FromBase64String(value));
                Stored[relative] = value;
            }
            catch (FormatException)
            {
                StorageRemove(key);
            }
        }

        Saver = new Timer(_ => Save(), null, Interval, Interval);
    }

    private static void Save()
    {
        if (!Directory.Exists(_folder))
        {
            return;
        }

        var present = new HashSet<string>(StringComparer.Ordinal);
        foreach (var file in Directory.EnumerateFiles(_folder, "*", SearchOption.AllDirectories))
        {
            var info = new FileInfo(file);
            if (info.Length > MaxFileBytes || file.EndsWith(".tmp", StringComparison.Ordinal))
            {
                continue;
            }

            var relative = Path.GetRelativePath(_folder, file).Replace('\\', '/');
            present.Add(relative);
            string value;
            try
            {
                value = Convert.ToBase64String(File.ReadAllBytes(file));
            }
            catch (IOException)
            {
                continue;
            }

            if ((!Stored.TryGetValue(relative, out var stored) || stored != value) && StorageSet(_prefix + relative, value))
            {
                Stored[relative] = value;
            }
        }

        foreach (var gone in Stored.Keys.Where(k => !present.Contains(k)).ToList())
        {
            StorageRemove(_prefix + gone);
            Stored.Remove(gone);
        }
    }

    [JSImport("storageKeys", "mnvt-host")]
    private static partial string[] StorageKeys(string prefix);

    [JSImport("storageGet", "mnvt-host")]
    private static partial string StorageGet(string key);

    [JSImport("storageSet", "mnvt-host")]
    private static partial bool StorageSet(string key, string value);

    [JSImport("storageRemove", "mnvt-host")]
    private static partial void StorageRemove(string key);
}
