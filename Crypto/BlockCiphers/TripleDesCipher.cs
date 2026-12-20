using CryptoCourseProject.Crypto.Primitives;

namespace CryptoCourseProject.Crypto.BlockCiphers;

public sealed class TripleDesCipher : IBlockCipher
{
    private readonly DesCipher _first;
    private readonly DesCipher _second;
    private readonly DesCipher _third;

    public TripleDesCipher(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (16 or 24))
            throw new ArgumentException("Ключ TripleDES должен иметь длину 16 или 24 байта.", nameof(key));

        _first = new DesCipher(key[..8]);
        _second = new DesCipher(key.Slice(8, 8));
        _third = new DesCipher(key.Length == 16 ? key[..8] : key.Slice(16, 8));
    }

    public int BlockSize => 8;

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<byte> first = stackalloc byte[BlockSize];
        Span<byte> second = stackalloc byte[BlockSize];
        _first.EncryptBlock(input, first);
        _second.DecryptBlock(first, second);
        _third.EncryptBlock(second, output);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        Span<byte> first = stackalloc byte[BlockSize];
        Span<byte> second = stackalloc byte[BlockSize];
        _third.DecryptBlock(input, first);
        _second.EncryptBlock(first, second);
        _first.DecryptBlock(second, output);
    }
}
