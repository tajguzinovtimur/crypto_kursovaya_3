using System.Buffers.Binary;
using CryptoCourseProject.Crypto.Modes;
using CryptoCourseProject.Crypto.Primitives;

namespace CryptoCourseProject.Crypto.FileProcessing;

public sealed class FileCipherService : IFileCipherService
{
    private const int LengthPrefixSize = sizeof(long);
    private readonly IBlockCipher _cipher;

    public FileCipherService(IBlockCipher cipher)
    {
        _cipher = cipher ?? throw new ArgumentNullException(nameof(cipher));
    }

    public async Task EncryptAsync(
        string inputPath,
        string outputPath,
        FileCipherOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var plainText = await File.ReadAllBytesAsync(inputPath, cancellationToken);
        var payload = new byte[LengthPrefixSize + plainText.Length];
        BinaryPrimitives.WriteInt64BigEndian(payload, plainText.Length);
        plainText.CopyTo(payload, LengthPrefixSize);

        var padded = Padding.Add(payload, _cipher.BlockSize, options.Padding);
        var processor = new BlockCipherModeProcessor(_cipher);
        var encrypted = processor.Encrypt(padded, options.InitializationVector, options.Mode);
        await File.WriteAllBytesAsync(outputPath, encrypted, cancellationToken);
    }

    public async Task DecryptAsync(
        string inputPath,
        string outputPath,
        FileCipherOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        var encrypted = await File.ReadAllBytesAsync(inputPath, cancellationToken);
        var processor = new BlockCipherModeProcessor(_cipher);
        var padded = processor.Decrypt(encrypted, options.InitializationVector, options.Mode);
        var payload = Padding.Remove(padded, _cipher.BlockSize, options.Padding);
        if (payload.Length < LengthPrefixSize)
            throw new InvalidDataException("Зашифрованный файл имеет некорректный заголовок.");

        var plainLength = BinaryPrimitives.ReadInt64BigEndian(payload);
        if (plainLength < 0 || plainLength > payload.Length - LengthPrefixSize)
            throw new InvalidDataException("Длина исходного файла в заголовке некорректна.");

        var plainText = payload.AsSpan(LengthPrefixSize, checked((int)plainLength)).ToArray();
        await File.WriteAllBytesAsync(outputPath, plainText, cancellationToken);
    }
}
