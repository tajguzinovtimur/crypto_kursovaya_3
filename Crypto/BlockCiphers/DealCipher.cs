using System.Buffers.Binary;
using CryptoCourseProject.Crypto.Primitives;

namespace CryptoCourseProject.Crypto.BlockCiphers;

public sealed class DealCipher : IBlockCipher
{
    private readonly ulong[] _roundKeys;

    public DealCipher(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Ключ DEAL должен иметь длину 16, 24 или 32 байта.", nameof(key));
        _roundKeys = CreateRoundKeys(key);
    }

    public int BlockSize => 16;

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);
        var left = BinaryPrimitives.ReadUInt64BigEndian(input);
        var right = BinaryPrimitives.ReadUInt64BigEndian(input[8..]);
        for (var round = 0; round < _roundKeys.Length; round++)
        {
            if ((round & 1) == 0)
                left ^= DesRound(_roundKeys[round], right);
            else
                right ^= DesRound(_roundKeys[round], left);
        }
        BinaryPrimitives.WriteUInt64BigEndian(output, left);
        BinaryPrimitives.WriteUInt64BigEndian(output[8..], right);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);
        var left = BinaryPrimitives.ReadUInt64BigEndian(input);
        var right = BinaryPrimitives.ReadUInt64BigEndian(input[8..]);
        for (var round = _roundKeys.Length - 1; round >= 0; round--)
        {
            if ((round & 1) == 0)
                left ^= DesRound(_roundKeys[round], right);
            else
                right ^= DesRound(_roundKeys[round], left);
        }
        BinaryPrimitives.WriteUInt64BigEndian(output, left);
        BinaryPrimitives.WriteUInt64BigEndian(output[8..], right);
    }

    private static ulong[] CreateRoundKeys(ReadOnlySpan<byte> key)
    {
        var keyBlocks = new ulong[key.Length / 8];
        for (var i = 0; i < keyBlocks.Length; i++)
            keyBlocks[i] = BinaryPrimitives.ReadUInt64BigEndian(key.Slice(i * 8, 8));

        var roundCount = keyBlocks.Length == 4 ? 8 : 6;
        var roundKeys = new ulong[roundCount];
        for (var round = 0; round < roundCount; round++)
        {
            var source = keyBlocks[round % keyBlocks.Length];
            if (round > 0)
                source ^= roundKeys[round - 1];
            if (round >= keyBlocks.Length)
                source ^= 1UL << (round - keyBlocks.Length);
            roundKeys[round] = DesRound(source, 0);
        }
        return roundKeys;
    }

    private static ulong DesRound(ulong key, ulong value)
    {
        Span<byte> keyBytes = stackalloc byte[8];
        Span<byte> valueBytes = stackalloc byte[8];
        Span<byte> output = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(keyBytes, key);
        BinaryPrimitives.WriteUInt64BigEndian(valueBytes, value);
        new DesCipher(keyBytes).EncryptBlock(valueBytes, output);
        return BinaryPrimitives.ReadUInt64BigEndian(output);
    }

    private static void ValidateBuffers(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length < 16 || output.Length < 16)
            throw new ArgumentException("Блок DEAL должен иметь длину 16 байт.");
    }
}
