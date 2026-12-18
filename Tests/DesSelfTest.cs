using CryptoCourseProject.Crypto.BlockCiphers;

namespace CryptoCourseProject.Tests;

public static class DesSelfTest
{
    public static void Run()
    {
        var cipher = new DesCipher(Convert.FromHexString("133457799BBCDFF1"));
        var plainText = Convert.FromHexString("0123456789ABCDEF");
        var expected = Convert.FromHexString("85E813540F0AB405");
        var encrypted = new byte[8];
        var restored = new byte[8];

        cipher.EncryptBlock(plainText, encrypted);
        if (!encrypted.SequenceEqual(expected))
            throw new InvalidOperationException("Тест DES: неверный результат шифрования.");

        cipher.DecryptBlock(encrypted, restored);
        if (!restored.SequenceEqual(plainText))
            throw new InvalidOperationException("Тест DES: неверный результат расшифрования.");
    }
}
