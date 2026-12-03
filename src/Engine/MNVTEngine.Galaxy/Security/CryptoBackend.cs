// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.

using System.Security.Cryptography;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;

namespace MNVTEngine.Galaxy.Security;

/// <summary>
/// The primitives the handshake and the session use: P-256 key agreement, HKDF-SHA256, AES-GCM and ECDSA verification.
/// The platform's (the .NET base class library) everywhere it has them; in a browser, which has none of them,
/// BouncyCastle's managed implementations of the same algorithms, so both ends speak the same protocol.
/// </summary>
internal static class CryptoBackend
{
    /// <summary>True in a browser; tests set it to run the managed implementations against the platform's.</summary>
    internal static bool Managed { get; set; } = OperatingSystem.IsBrowser();

    public static KeyAgreement CreateKeyAgreement() => Managed ? new ManagedKeyAgreement() : new PlatformKeyAgreement();

    public static Aead CreateAead(byte[] key, int tagSize) => Managed ? new ManagedAead(key, tagSize) : new PlatformAead(key, tagSize);

    public static void DeriveKey(ReadOnlySpan<byte> secret, Span<byte> output, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info) =>
        DeriveKey(secret, output, salt, info, Managed);

    internal static void DeriveKey(ReadOnlySpan<byte> secret, Span<byte> output, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, bool managed)
    {
        if (!managed)
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, output, salt, info);
            return;
        }

        var hkdf = new HkdfBytesGenerator(new Sha256Digest());
        hkdf.Init(new HkdfParameters(secret.ToArray(), salt.ToArray(), info.ToArray()));
        hkdf.GenerateBytes(output);
    }

    /// <summary>Verifies an ECDSA P-256 / SHA-256 signature in the IEEE P1363 form (r and s, 32 bytes each).</summary>
    public static bool VerifySignature(ReadOnlySpan<byte> publicKeySpki, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) =>
        VerifySignature(publicKeySpki, data, signature, Managed);

    internal static bool VerifySignature(ReadOnlySpan<byte> publicKeySpki, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, bool managed)
    {
        if (!managed)
        {
            using var key = ECDsa.Create();
            try
            {
                key.ImportSubjectPublicKeyInfo(publicKeySpki, out _);
                return key.VerifyData(data, signature, HashAlgorithmName.SHA256);
            }
            catch (CryptographicException)
            {
                return false;
            }
        }

        if (signature.Length != 64 || !ManagedKeyAgreement.TryImport(publicKeySpki, out var publicKey))
        {
            return false;
        }

        var digest = new Sha256Digest();
        digest.BlockUpdate(data);
        var hash = new byte[digest.GetDigestSize()];
        digest.DoFinal(hash);
        var signer = new ECDsaSigner();
        signer.Init(false, publicKey);
        return signer.VerifySignature(hash, new BigInteger(1, signature[..32].ToArray()), new BigInteger(1, signature[32..].ToArray()));
    }
}

/// <summary>One side's ephemeral P-256 key pair, for one handshake.</summary>
internal abstract class KeyAgreement : IDisposable
{
    /// <summary>The public key (SubjectPublicKeyInfo) to send to the peer.</summary>
    public abstract byte[] PublicKey { get; }

    /// <summary>The raw shared secret (the x coordinate, 32 bytes) with the peer's public key; <see cref="CryptographicException"/> on a bad key.</summary>
    public abstract byte[] Agree(ReadOnlySpan<byte> peerPublicKeySpki);

    public abstract void Dispose();
}

internal sealed class PlatformKeyAgreement : KeyAgreement
{
    private readonly ECDiffieHellman _key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

    public PlatformKeyAgreement() => PublicKey = _key.PublicKey.ExportSubjectPublicKeyInfo();

    public override byte[] PublicKey { get; }

    public override byte[] Agree(ReadOnlySpan<byte> peerPublicKeySpki)
    {
        using var peer = ECDiffieHellman.Create();
        peer.ImportSubjectPublicKeyInfo(peerPublicKeySpki, out _);
        return _key.DeriveRawSecretAgreement(peer.PublicKey);
    }

    public override void Dispose() => _key.Dispose();
}

internal sealed class ManagedKeyAgreement : KeyAgreement
{
    private readonly ECPrivateKeyParameters _private;

    public ManagedKeyAgreement()
    {
        var generator = new ECKeyPairGenerator();
        generator.Init(new ECKeyGenerationParameters(SecObjectIdentifiers.SecP256r1, new SecureRandom()));
        var pair = generator.GenerateKeyPair();
        _private = (ECPrivateKeyParameters)pair.Private;
        PublicKey = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(pair.Public).GetEncoded();
    }

    public override byte[] PublicKey { get; }

    public override byte[] Agree(ReadOnlySpan<byte> peerPublicKeySpki)
    {
        if (!TryImport(peerPublicKeySpki, out var peer))
        {
            throw new CryptographicException("The peer's public key is not a P-256 key.");
        }

        var agreement = new ECDHBasicAgreement();
        agreement.Init(_private);
        try
        {
            return BigIntegers.AsUnsignedByteArray(32, agreement.CalculateAgreement(peer));
        }
        catch (InvalidOperationException ex)
        {
            throw new CryptographicException("The key agreement failed.", ex);
        }
    }

    /// <summary>A P-256 public key from its SubjectPublicKeyInfo; false for anything else or malformed input.</summary>
    internal static bool TryImport(ReadOnlySpan<byte> spki, out ECPublicKeyParameters key)
    {
        key = null!;
        try
        {
            if (PublicKeyFactory.CreateKey(spki.ToArray()) is ECPublicKeyParameters ec && ec.Parameters.Curve.Equals(SecNamedCurves.GetByOid(SecObjectIdentifiers.SecP256r1).Curve))
            {
                key = ec;
                return true;
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or InvalidCastException or Org.BouncyCastle.Security.SecurityUtilityException)
        {
        }

        return false;
    }

    public override void Dispose()
    {
    }
}

/// <summary>AES-GCM with one key: seals and opens datagrams with a 12-byte nonce.</summary>
internal abstract class Aead : IDisposable
{
    public abstract void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData);

    /// <summary>Writes the plaintext only when the tag matches; false otherwise.</summary>
    public abstract bool TryDecrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> associatedData);

    public abstract void Dispose();
}

internal sealed class PlatformAead(byte[] key, int tagSize) : Aead
{
    private readonly AesGcm _aes = new(key, tagSize);

    public override void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData) =>
        _aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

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

    public override void Dispose() => _aes.Dispose();
}

internal sealed class ManagedAead(byte[] key, int tagSize) : Aead
{
    private readonly KeyParameter _key = new(key);
    private readonly GcmBlockCipher _cipher = new(AesUtilities.CreateEngine());

    public override void Encrypt(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> associatedData)
    {
        _cipher.Init(true, new AeadParameters(_key, tagSize * 8, nonce.ToArray(), associatedData.ToArray()));
        var output = new byte[plaintext.Length + tagSize];
        var written = _cipher.ProcessBytes(plaintext, output);
        _cipher.DoFinal(output.AsSpan(written));
        output.AsSpan(0, plaintext.Length).CopyTo(ciphertext);
        output.AsSpan(plaintext.Length, tagSize).CopyTo(tag);
    }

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

    public override void Dispose()
    {
    }
}
