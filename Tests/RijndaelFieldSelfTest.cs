using CryptoCourseProject.Crypto.BlockCiphers.Rijndael;

namespace CryptoCourseProject.Tests;

public static class RijndaelFieldSelfTest
{
    public static void Run()
    {
        if (GaloisField256.Multiply(0x57, 0x83) != 0xC1)
            throw new InvalidOperationException("Тест поля Галуа: неверное умножение.");

        for (var value = 1; value < 256; value++)
        {
            var inverse = GaloisField256.MultiplicativeInverse((byte)value);
            if (GaloisField256.Multiply((byte)value, inverse) != 1)
                throw new InvalidOperationException("Тест поля Галуа: неверный обратный элемент.");
        }
    }
}
