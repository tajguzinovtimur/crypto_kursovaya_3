using System.Numerics;
using CryptoCourseProject.Crypto.Asymmetric;

namespace CryptoCourseProject.Tests;

public static class RsaSelfTest
{
    public static void Run()
    {
        var service = new RsaService();
        var keyPair = service.GenerateKeyPair(512);
        var message = new BigInteger(42);
        var encrypted = service.Encrypt(message, keyPair);
        var decrypted = service.Decrypt(encrypted, keyPair);
        if (decrypted != message)
            throw new InvalidOperationException("Тест RSA: ошибка шифрования или расшифрования.");

        // Небольшой учебный ключ с малой d для проверки атаки Винера.
        var weakModulus = new BigInteger(100440259);
        var weakPublicExponent = new BigInteger(66946811);
        if (!service.TryRecoverPrivateExponentByWiener(weakModulus, weakPublicExponent, out var recovered) || recovered != 3)
            throw new InvalidOperationException("Тест RSA: атака Винера не восстановила малую закрытую экспоненту.");

        var protectedKey = service.GenerateKeyPair(512);
        if (service.TryRecoverPrivateExponentByWiener(
                protectedKey.Modulus,
                protectedKey.PublicExponent,
                out _))
            throw new InvalidOperationException("Тест RSA: сгенерированный ключ уязвим для атаки Винера.");
    }
}
