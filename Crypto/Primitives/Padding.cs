using System.Security.Cryptography;

namespace CryptoCourseProject.Crypto.Primitives;

public static class Padding
{
    public static byte[] Add(ReadOnlySpan<byte> data, int blockSize, PaddingKind kind)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(blockSize, 0);
        var count = blockSize - data.Length % blockSize;
        if (kind == PaddingKind.Zeros && count == blockSize)
            count = 0;

        var result = new byte[data.Length + count];
        data.CopyTo(result);
        if (count == 0)
            return result;

        switch (kind)
        {
            case PaddingKind.Zeros:
                break;
            case PaddingKind.AnsiX923:
                result[^1] = (byte)count;
                break;
            case PaddingKind.Pkcs7:
                result.AsSpan(data.Length).Fill((byte)count);
                break;
            case PaddingKind.Iso10126:
                RandomNumberGenerator.Fill(result.AsSpan(data.Length, count - 1));
                result[^1] = (byte)count;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(kind));
        }

        return result;
    }

    public static byte[] Remove(ReadOnlySpan<byte> data, int blockSize, PaddingKind kind)
    {
        if (data.Length == 0 || data.Length % blockSize != 0)
            throw new CryptographicException("Размер данных не кратен размеру блока.");
        if (kind == PaddingKind.Zeros)
        {
            var length = data.Length;
            while (length > 0 && data[length - 1] == 0)
                length--;
            return data[..length].ToArray();
        }

        var count = data[^1];
        if (count is 0 or > 255 || count > data.Length || count > blockSize)
            throw new CryptographicException("Некорректная набивка.");

        if (kind is PaddingKind.Pkcs7 or PaddingKind.AnsiX923)
        {
            var suffix = data[^count..];
            var hasInvalidByte = false;
            for (var i = 0; i < suffix.Length; i++)
            {
                var expected = count;
                if (kind == PaddingKind.Pkcs7 && suffix[i] != expected)
                {
                    hasInvalidByte = true;
                    break;
                }
                if (kind == PaddingKind.AnsiX923 && i < suffix.Length - 1 && suffix[i] != 0)
                {
                    hasInvalidByte = true;
                    break;
                }
            }
            if (hasInvalidByte)
                throw new CryptographicException($"Некорректная {kind}-набивка.");
        }

        return data[..^count].ToArray();
    }
}
