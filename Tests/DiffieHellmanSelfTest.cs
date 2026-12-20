using System.Numerics;
using CryptoCourseProject.Crypto.Asymmetric;
using CryptoCourseProject.Crypto.BlockCiphers.Rijndael;

namespace CryptoCourseProject.Tests;

public static class DiffieHellmanSelfTest
{
    public static void Run()
    {
        var service = new DiffieHellmanService();
        var parameters = new DiffieHellmanParameters(new BigInteger(23), new BigInteger(5));
        var alice = service.CreateKeyExchange(parameters);
        var bob = service.CreateKeyExchange(parameters);

        var aliceSecret = service.DeriveSharedSecret(alice, bob.PublicKey);
        var bobSecret = service.DeriveSharedSecret(bob, alice.PublicKey);
        if (aliceSecret != bobSecret)
            throw new InvalidOperationException("Тест Диффи—Хеллмана: общие секреты не совпали.");

        var aliceKey = service.DeriveSymmetricKey(aliceSecret, 16);
        var bobKey = service.DeriveSymmetricKey(bobSecret, 16);
        if (!aliceKey.SequenceEqual(bobKey))
            throw new InvalidOperationException("Тест Диффи—Хеллмана: симметричные ключи не совпали.");

        var cipher = new RijndaelCipher(aliceKey);
        var plainText = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        var encrypted = new byte[cipher.BlockSize];
        var restored = new byte[cipher.BlockSize];
        cipher.EncryptBlock(plainText, encrypted);
        var receiverCipher = new RijndaelCipher(bobKey);
        receiverCipher.DecryptBlock(encrypted, restored);
        if (!restored.SequenceEqual(plainText))
            throw new InvalidOperationException("Тест Диффи—Хеллмана: симметричный ключ не расшифровал сообщение.");
    }
}
