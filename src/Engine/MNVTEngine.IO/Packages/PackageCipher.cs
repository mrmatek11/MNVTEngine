// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.

using System.Security.Cryptography;

namespace MNVTEngine.IO.Packages;

/// <summary>
/// AES-GCM for reading encrypted packages: the platform's. A host where .NET has none (browsers) sets
/// <see cref="Factory"/> to an implementation of the same algorithm before opening packages.
/// </summary>
public abstract class PackageCipher : IDisposable
{
    /// <summary>Creates a cipher for a key and a tag size in bytes; null (the default) uses the platform's AES-GCM.</summary>
    public static Func<byte[], int, PackageCipher>? Factory { get; set; }

    internal static PackageCipher Create(byte[] key) => Factory?.Invoke(key, PackageFormat.TagSize) ?? new PlatformCipher(key);

    /// <summary>Decrypts and authenticates; false, with <paramref name="plaintext"/> unspecified, when the tag does not match.
    /// <paramref name="plaintext"/> may be <paramref name="ciphertext"/> itself.</summary>
    public abstract bool TryDecrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData);

    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
    }

    private sealed class PlatformCipher(byte[] key) : PackageCipher
    {
        private readonly AesGcm _aes = new(key, PackageFormat.TagSize);

        public override bool TryDecrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
        {
            try
            {
                _aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
                return true;
            }
            catch (AuthenticationTagMismatchException)
            {
                return false;
            }
        }

        protected override void Dispose(bool disposing)
        {
            _aes.Dispose();
            base.Dispose(disposing);
        }
    }
}
