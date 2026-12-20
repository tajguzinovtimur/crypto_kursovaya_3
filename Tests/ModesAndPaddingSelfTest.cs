using CryptoCourseProject.Crypto.BlockCiphers;
using CryptoCourseProject.Crypto.Modes;
using CryptoCourseProject.Crypto.Primitives;

namespace CryptoCourseProject.Tests;

public static class ModesAndPaddingSelfTest
{
    public static void Run()
    {
        var cipher = new DesCipher(Convert.FromHexString("133457799BBCDFF1"));
        var processor = new BlockCipherModeProcessor(cipher);
        var plainText = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
        var iv = Convert.FromHexString("0102030405060708");

        foreach (var mode in new[]
        {
            CipherModeKind.Ecb,
            CipherModeKind.Cbc,
            CipherModeKind.Pcbc,
            CipherModeKind.Cfb,
            CipherModeKind.Ofb,
            CipherModeKind.Ctr,
            CipherModeKind.RandomDelta
        })
        {
            var encrypted = processor.Encrypt(plainText, iv, mode);
            var restored = processor.Decrypt(encrypted, iv, mode);
            if (!restored.SequenceEqual(plainText))
                throw new InvalidOperationException($"Тест режима {mode}: данные не восстановились.");
        }

        // Последний байт ненулевой: нулевая набивка удаляется по завершающим нулевым байтам.
        var nonAligned = Enumerable.Range(1, 13).Select(value => (byte)value).ToArray();
        foreach (var padding in Enum.GetValues<PaddingKind>())
        {
            var padded = Padding.Add(nonAligned, cipher.BlockSize, padding);
            var restored = Padding.Remove(padded, cipher.BlockSize, padding);
            if (!restored.SequenceEqual(nonAligned))
                throw new InvalidOperationException($"Тест набивки {padding}: данные не восстановились.");
        }
    }
}
