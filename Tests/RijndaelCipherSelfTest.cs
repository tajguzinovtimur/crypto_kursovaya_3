using CryptoCourseProject.Crypto.BlockCiphers.Rijndael;

namespace CryptoCourseProject.Tests;

public static class RijndaelCipherSelfTest
{
    public static void Run()
    {
        CheckAesVector("000102030405060708090A0B0C0D0E0F", "00112233445566778899AABBCCDDEEFF", "69C4E0D86A7B0430D8CDB78070B4C55A");
        CheckAesVector("000102030405060708090A0B0C0D0E0F1011121314151617", "00112233445566778899AABBCCDDEEFF", "DDA97CA4864CDFE06EAF70A0EC0D7191");
        CheckAesVector("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "00112233445566778899AABBCCDDEEFF", "8EA2B7CA516745BFEAFC49904B496089");

        var plain = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
        foreach (var blockSize in new[] { 192, 256 })
        {
            var key = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
            var input = plain[..(blockSize / 8)];
            var encrypted = new byte[input.Length];
            var restored = new byte[input.Length];
            var cipher = new RijndaelCipher(key, blockSize);
            cipher.EncryptBlock(input, encrypted);
            cipher.DecryptBlock(encrypted, restored);
            if (!restored.SequenceEqual(input))
                throw new InvalidOperationException($"Тест Rijndael-{blockSize}: данные не восстановились.");
        }
    }

    private static void CheckAesVector(string keyHex, string plainHex, string expectedHex)
    {
        var cipher = new RijndaelCipher(Convert.FromHexString(keyHex));
        var encrypted = new byte[16];
        var restored = new byte[16];
        cipher.EncryptBlock(Convert.FromHexString(plainHex), encrypted);
        if (!encrypted.SequenceEqual(Convert.FromHexString(expectedHex)))
            throw new InvalidOperationException("Тест AES/Rijndael: неверный результат шифрования.");
        cipher.DecryptBlock(encrypted, restored);
        if (!restored.SequenceEqual(Convert.FromHexString(plainHex)))
            throw new InvalidOperationException("Тест AES/Rijndael: неверный результат расшифрования.");
    }
}
