// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.

using MNVTEngine.IO.Packages;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace MNVTEngine.WebHost;

/// <summary>AES-GCM for encrypted packages (downloaded worlds, DLC) in the browser, where .NET has none: BouncyCastle's.</summary>
internal sealed class BrowserPackageCipher(byte[] key, int tagSize) : PackageCipher
{
    private readonly KeyParameter _key = new(key);
    private readonly GcmBlockCipher _cipher = new(AesUtilities.CreateEngine());

    public override bool TryDecrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        _cipher.Init(false, new AeadParameters(_key, tagSize * 8, nonce.ToArray(), associatedData.ToArray()));
        var input = new byte[ciphertext.Length + tag.Length];
        ciphertext.CopyTo(input);
        tag.CopyTo(input.AsSpan(ciphertext.Length));
        var output = new byte[ciphertext.Length];
        try
        {
            var written = _cipher.ProcessBytes(input, output);
            _cipher.DoFinal(output.AsSpan(written));
        }
        catch (InvalidCipherTextException)
        {
            return false;
        }

        output.CopyTo(plaintext);
        return true;
    }
}
