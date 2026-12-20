using System.Buffers.Binary;
using CryptoCourseProject.Crypto.Primitives;

namespace CryptoCourseProject.Crypto.BlockCiphers.Rijndael;

public sealed class RijndaelCipher : IBlockCipher
{
    private readonly int _columns;
    private readonly int _rounds;
    private readonly uint[] _roundKeys;

    public RijndaelCipher(ReadOnlySpan<byte> key, int blockSizeBits = 128)
    {
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Ключ Rijndael должен иметь длину 128, 192 или 256 бит.", nameof(key));
        if (blockSizeBits is not (128 or 192 or 256))
            throw new ArgumentOutOfRangeException(nameof(blockSizeBits));

        _columns = blockSizeBits / 32;
        var keyWords = key.Length / 4;
        _rounds = Math.Max(_columns, keyWords) + 6;
        _roundKeys = ExpandKey(key, keyWords, _columns, _rounds);
    }

    public int BlockSize => _columns * 4;

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);
        var state = input[..BlockSize].ToArray();
        AddRoundKey(state, 0);
        for (var round = 1; round < _rounds; round++)
        {
            SubBytes(state);
            ShiftRows(state);
            MixColumns(state);
            AddRoundKey(state, round);
        }
        SubBytes(state);
        ShiftRows(state);
        AddRoundKey(state, _rounds);
        state.CopyTo(output);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ValidateBuffers(input, output);
        var state = input[..BlockSize].ToArray();
        AddRoundKey(state, _rounds);
        for (var round = _rounds - 1; round > 0; round--)
        {
            InverseShiftRows(state);
            InverseSubBytes(state);
            AddRoundKey(state, round);
            InverseMixColumns(state);
        }
        InverseShiftRows(state);
        InverseSubBytes(state);
        AddRoundKey(state, 0);
        state.CopyTo(output);
    }

    private void AddRoundKey(Span<byte> state, int round)
    {
        var offset = round * _columns;
        for (var column = 0; column < _columns; column++)
        {
            var word = _roundKeys[offset + column];
            state[column * 4] ^= (byte)(word >> 24);
            state[column * 4 + 1] ^= (byte)(word >> 16);
            state[column * 4 + 2] ^= (byte)(word >> 8);
            state[column * 4 + 3] ^= (byte)word;
        }
    }

    private void SubBytes(Span<byte> state)
    {
        for (var i = 0; i < state.Length; i++) state[i] = SBox(state[i]);
    }

    private void InverseSubBytes(Span<byte> state)
    {
        for (var i = 0; i < state.Length; i++) state[i] = InverseSBox(state[i]);
    }

    private void ShiftRows(Span<byte> state)
    {
        var copy = state.ToArray();
        for (var row = 1; row < 4; row++)
            for (var column = 0; column < _columns; column++)
                state[column * 4 + row] = copy[((column + row) % _columns) * 4 + row];
    }

    private void InverseShiftRows(Span<byte> state)
    {
        var copy = state.ToArray();
        for (var row = 1; row < 4; row++)
            for (var column = 0; column < _columns; column++)
                state[column * 4 + row] = copy[((column - row + _columns) % _columns) * 4 + row];
    }

    private void MixColumns(Span<byte> state)
    {
        for (var column = 0; column < _columns; column++)
        {
            var offset = column * 4;
            var a0 = state[offset];
            var a1 = state[offset + 1];
            var a2 = state[offset + 2];
            var a3 = state[offset + 3];
            state[offset] = (byte)(GaloisField256.Multiply(a0, 2) ^ GaloisField256.Multiply(a1, 3) ^ a2 ^ a3);
            state[offset + 1] = (byte)(a0 ^ GaloisField256.Multiply(a1, 2) ^ GaloisField256.Multiply(a2, 3) ^ a3);
            state[offset + 2] = (byte)(a0 ^ a1 ^ GaloisField256.Multiply(a2, 2) ^ GaloisField256.Multiply(a3, 3));
            state[offset + 3] = (byte)(GaloisField256.Multiply(a0, 3) ^ a1 ^ a2 ^ GaloisField256.Multiply(a3, 2));
        }
    }

    private void InverseMixColumns(Span<byte> state)
    {
        for (var column = 0; column < _columns; column++)
        {
            var offset = column * 4;
            var a0 = state[offset];
            var a1 = state[offset + 1];
            var a2 = state[offset + 2];
            var a3 = state[offset + 3];
            state[offset] = (byte)(GaloisField256.Multiply(a0, 14) ^ GaloisField256.Multiply(a1, 11) ^ GaloisField256.Multiply(a2, 13) ^ GaloisField256.Multiply(a3, 9));
            state[offset + 1] = (byte)(GaloisField256.Multiply(a0, 9) ^ GaloisField256.Multiply(a1, 14) ^ GaloisField256.Multiply(a2, 11) ^ GaloisField256.Multiply(a3, 13));
            state[offset + 2] = (byte)(GaloisField256.Multiply(a0, 13) ^ GaloisField256.Multiply(a1, 9) ^ GaloisField256.Multiply(a2, 14) ^ GaloisField256.Multiply(a3, 11));
            state[offset + 3] = (byte)(GaloisField256.Multiply(a0, 11) ^ GaloisField256.Multiply(a1, 13) ^ GaloisField256.Multiply(a2, 9) ^ GaloisField256.Multiply(a3, 14));
        }
    }

    private static uint[] ExpandKey(ReadOnlySpan<byte> key, int keyWords, int columns, int rounds)
    {
        var words = new uint[columns * (rounds + 1)];
        for (var i = 0; i < keyWords; i++)
            words[i] = BinaryPrimitives.ReadUInt32BigEndian(key.Slice(i * 4, 4));

        for (var i = keyWords; i < words.Length; i++)
        {
            var temp = words[i - 1];
            if (i % keyWords == 0)
                temp = SubWord(RotWord(temp)) ^ ((uint)GaloisField256.Power(2, i / keyWords - 1) << 24);
            else if (keyWords > 6 && i % keyWords == 4)
                temp = SubWord(temp);
            words[i] = words[i - keyWords] ^ temp;
        }
        return words;
    }

    private static uint SubWord(uint word) =>
        ((uint)SBox((byte)(word >> 24)) << 24) |
        ((uint)SBox((byte)(word >> 16)) << 16) |
        ((uint)SBox((byte)(word >> 8)) << 8) |
        SBox((byte)word);

    private static uint RotWord(uint word) => (word << 8) | (word >> 24);

    private static byte SBox(byte value)
    {
        var inverse = value == 0 ? (byte)0 : GaloisField256.MultiplicativeInverse(value);
        return (byte)(inverse ^ RotateLeft(inverse, 1) ^ RotateLeft(inverse, 2) ^ RotateLeft(inverse, 3) ^ RotateLeft(inverse, 4) ^ 0x63);
    }

    private static byte InverseSBox(byte value)
    {
        for (var candidate = 0; candidate < 256; candidate++)
            if (SBox((byte)candidate) == value) return (byte)candidate;
        throw new InvalidOperationException("Некорректное значение S-box.");
    }

    private static byte RotateLeft(byte value, int count) => (byte)((value << count) | (value >> (8 - count)));

    private void ValidateBuffers(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length < BlockSize || output.Length < BlockSize)
            throw new ArgumentException($"Блок Rijndael должен иметь длину {BlockSize} байт.");
    }
}
