using System.Numerics;
using CryptoCourseProject.Crypto.Asymmetric;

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
    }
}
