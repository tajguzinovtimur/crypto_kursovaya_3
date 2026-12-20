using CryptoCourseProject.Crypto.BlockCiphers;

namespace CryptoCourseProject.Tests;

public static class TripleDesSelfTest
{
    public static void Run()
    {
        var key = Convert.FromHexString("0123456789ABCDEFFEDCBA98765432100011223344556677");
        var plainText = Convert.FromHexString("1234567890ABCDEF");
        var encrypted = new byte[8];
        var restored = new byte[8];
        var cipher = new TripleDesCipher(key);

        cipher.EncryptBlock(plainText, encrypted);
        cipher.DecryptBlock(encrypted, restored);
        if (!restored.SequenceEqual(plainText))
            throw new InvalidOperationException("Тест TripleDES: результат расшифрования не совпал с исходными данными.");
    }
}
