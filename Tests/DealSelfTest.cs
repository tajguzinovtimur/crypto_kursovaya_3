using CryptoCourseProject.Crypto.BlockCiphers;

namespace CryptoCourseProject.Tests;

public static class DealSelfTest
{
    public static void Run()
    {
        var plainText = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        foreach (var keyLength in new[] { 16, 24, 32 })
        {
            var key = Enumerable.Range(1, keyLength).Select(value => (byte)value).ToArray();
            var cipher = new DealCipher(key);
            var encrypted = new byte[16];
            var restored = new byte[16];
            cipher.EncryptBlock(plainText, encrypted);
            cipher.DecryptBlock(encrypted, restored);
            if (!restored.SequenceEqual(plainText))
                throw new InvalidOperationException($"Тест DEAL-{keyLength * 8}: данные не восстановились.");
        }
    }
}
