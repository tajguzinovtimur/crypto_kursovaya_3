using CryptoCourseProject.Crypto.Primitives;
using System.Security.Cryptography;

namespace CryptoCourseProject.Crypto.Modes;

public sealed class BlockCipherModeProcessor
{
    private readonly IBlockCipher _cipher;

    public BlockCipherModeProcessor(IBlockCipher cipher)
    {
        _cipher = cipher;
    }

    public byte[] Encrypt(ReadOnlySpan<byte> data, ReadOnlySpan<byte> iv, CipherModeKind mode)
    {
        ValidateIv(iv, mode);
        return mode switch
        {
            CipherModeKind.Ecb => ProcessEcb(data, encrypt: true),
            CipherModeKind.Cbc => ProcessCbc(data, iv, encrypt: true),
            CipherModeKind.Pcbc => ProcessPcbc(data, iv, encrypt: true),
            CipherModeKind.Cfb => ProcessCfb(data, iv, encrypt: true),
            CipherModeKind.Ofb => ProcessOfb(data, iv),
            CipherModeKind.Ctr => ProcessCtr(data, iv),
            CipherModeKind.RandomDelta => ProcessRandomDelta(data, iv, encrypt: true),
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        };
    }

    public byte[] Decrypt(ReadOnlySpan<byte> data, ReadOnlySpan<byte> iv, CipherModeKind mode)
    {
        ValidateIv(iv, mode);
        return mode switch
        {
            CipherModeKind.Ecb => ProcessEcb(data, encrypt: false),
            CipherModeKind.Cbc => ProcessCbc(data, iv, encrypt: false),
            CipherModeKind.Pcbc => ProcessPcbc(data, iv, encrypt: false),
            CipherModeKind.Cfb => ProcessCfb(data, iv, encrypt: false),
            CipherModeKind.Ofb => ProcessOfb(data, iv),
            CipherModeKind.Ctr => ProcessCtr(data, iv),
            CipherModeKind.RandomDelta => ProcessRandomDelta(data, iv, encrypt: false),
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        };
    }

    private byte[] ProcessEcb(ReadOnlySpan<byte> data, bool encrypt)
    {
        EnsureAligned(data);
        var output = new byte[data.Length];
        for (var offset = 0; offset < data.Length; offset += _cipher.BlockSize)
            ProcessBlock(data[offset..], output.AsSpan(offset), encrypt);
        return output;
    }

    private byte[] ProcessCbc(ReadOnlySpan<byte> data, ReadOnlySpan<byte> iv, bool encrypt)
    {
        EnsureAligned(data);
        var output = new byte[data.Length];
        var previous = iv.ToArray();
        Span<byte> block = stackalloc byte[64];
        for (var offset = 0; offset < data.Length; offset += _cipher.BlockSize)
        {
            var current = data.Slice(offset, _cipher.BlockSize);
            if (encrypt)
            {
                Xor(current, previous, block[.._cipher.BlockSize]);
                _cipher.EncryptBlock(block[.._cipher.BlockSize], output.AsSpan(offset, _cipher.BlockSize));
                output.AsSpan(offset, _cipher.BlockSize).CopyTo(previous);
            }
            else
            {
                _cipher.DecryptBlock(current, block[.._cipher.BlockSize]);
                Xor(block[.._cipher.BlockSize], previous, output.AsSpan(offset, _cipher.BlockSize));
                current.CopyTo(previous);
            }
        }
        return output;
    }

    private byte[] ProcessPcbc(ReadOnlySpan<byte> data, ReadOnlySpan<byte> iv, bool encrypt)
    {
        EnsureAligned(data);
        var output = new byte[data.Length];
        var previous = iv.ToArray();
        Span<byte> block = stackalloc byte[64];
        for (var offset = 0; offset < data.Length; offset += _cipher.BlockSize)
        {
            var current = data.Slice(offset, _cipher.BlockSize);
            if (encrypt)
            {
                Xor(current, previous, block[.._cipher.BlockSize]);
                _cipher.EncryptBlock(block[.._cipher.BlockSize], output.AsSpan(offset, _cipher.BlockSize));
            }
            else
            {
                _cipher.DecryptBlock(current, block[.._cipher.BlockSize]);
                Xor(block[.._cipher.BlockSize], previous, output.AsSpan(offset, _cipher.BlockSize));
            }
            for (var i = 0; i < _cipher.BlockSize; i++)
                previous[i] = (byte)(current[i] ^ output[offset + i]);
        }
        return output;
    }

    private byte[] ProcessCfb(ReadOnlySpan<byte> data, ReadOnlySpan<byte> iv, bool encrypt)
    {
        var output = new byte[data.Length];
        var feedback = iv.ToArray();
        Span<byte> gamma = stackalloc byte[64];
        for (var offset = 0; offset < data.Length; offset += _cipher.BlockSize)
        {
            _cipher.EncryptBlock(feedback, gamma[.._cipher.BlockSize]);
            var count = Math.Min(_cipher.BlockSize, data.Length - offset);
            for (var i = 0; i < count; i++)
                output[offset + i] = (byte)(data[offset + i] ^ gamma[i]);
            if (count == _cipher.BlockSize)
            {
                if (encrypt) output.AsSpan(offset, count).CopyTo(feedback);
                else data.Slice(offset, count).CopyTo(feedback);
            }
        }
        return output;
    }

    private byte[] ProcessOfb(ReadOnlySpan<byte> data, ReadOnlySpan<byte> iv)
    {
        var output = new byte[data.Length];
        var state = iv.ToArray();
        Span<byte> gamma = stackalloc byte[64];
        for (var offset = 0; offset < data.Length; offset += _cipher.BlockSize)
        {
            _cipher.EncryptBlock(state, gamma[.._cipher.BlockSize]);
            gamma[.._cipher.BlockSize].CopyTo(state);
            var count = Math.Min(_cipher.BlockSize, data.Length - offset);
            for (var i = 0; i < count; i++)
                output[offset + i] = (byte)(data[offset + i] ^ gamma[i]);
        }
        return output;
    }

    private byte[] ProcessCtr(ReadOnlySpan<byte> data, ReadOnlySpan<byte> iv)
    {
        var output = new byte[data.Length];
        var counter = iv.ToArray();
        Span<byte> gamma = stackalloc byte[64];
        for (var offset = 0; offset < data.Length; offset += _cipher.BlockSize)
        {
            _cipher.EncryptBlock(counter, gamma[.._cipher.BlockSize]);
            var count = Math.Min(_cipher.BlockSize, data.Length - offset);
            for (var i = 0; i < count; i++)
                output[offset + i] = (byte)(data[offset + i] ^ gamma[i]);
            IncrementCounter(counter);
        }
        return output;
    }

    private byte[] ProcessRandomDelta(ReadOnlySpan<byte> data, ReadOnlySpan<byte> iv, bool encrypt)
    {
        EnsureAligned(data);
        var output = new byte[data.Length];
        var counter = iv.ToArray();
        var delta = SHA256.HashData(iv)[.._cipher.BlockSize];
        if (delta.All(value => value == 0))
            delta[^1] = 1;

        Span<byte> block = stackalloc byte[64];
        for (var offset = 0; offset < data.Length; offset += _cipher.BlockSize)
        {
            var current = data.Slice(offset, _cipher.BlockSize);
            if (encrypt)
            {
                Xor(current, counter, block[.._cipher.BlockSize]);
                _cipher.EncryptBlock(block[.._cipher.BlockSize], output.AsSpan(offset, _cipher.BlockSize));
            }
            else
            {
                _cipher.DecryptBlock(current, block[.._cipher.BlockSize]);
                Xor(block[.._cipher.BlockSize], counter, output.AsSpan(offset, _cipher.BlockSize));
            }
            AddCounter(counter, delta);
        }
        return output;
    }

    private void ProcessBlock(ReadOnlySpan<byte> input, Span<byte> output, bool encrypt)
    {
        if (encrypt) _cipher.EncryptBlock(input[.._cipher.BlockSize], output[.._cipher.BlockSize]);
        else _cipher.DecryptBlock(input[.._cipher.BlockSize], output[.._cipher.BlockSize]);
    }

    private void ValidateIv(ReadOnlySpan<byte> iv, CipherModeKind mode)
    {
        if (mode != CipherModeKind.Ecb && iv.Length != _cipher.BlockSize)
            throw new ArgumentException("Размер IV должен совпадать с размером блока.", nameof(iv));
    }

    private void EnsureAligned(ReadOnlySpan<byte> data)
    {
        if (data.Length % _cipher.BlockSize != 0)
            throw new ArgumentException("Данные должны быть дополнены до полного блока.", nameof(data));
    }

    private static void Xor(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, Span<byte> destination)
    {
        for (var i = 0; i < left.Length; i++) destination[i] = (byte)(left[i] ^ right[i]);
    }

    private static void IncrementCounter(Span<byte> counter)
    {
        for (var i = counter.Length - 1; i >= 0; i--)
            if (++counter[i] != 0) break;
    }

    private static void AddCounter(Span<byte> counter, ReadOnlySpan<byte> delta)
    {
        var carry = 0;
        for (var i = counter.Length - 1; i >= 0; i--)
        {
            var value = counter[i] + delta[i] + carry;
            counter[i] = (byte)value;
            carry = value >> 8;
        }
    }
}
