using System.Numerics;
using System.Security.Cryptography;

namespace CryptoCourseProject.Crypto.Asymmetric;

public sealed record RsaKeyPair(BigInteger Modulus, BigInteger PublicExponent, BigInteger PrivateExponent);

public sealed class RsaService
{
    public RsaKeyPair GenerateKeyPair(int bitLength = 2048)
    {
        if (bitLength < 512 || bitLength % 2 != 0)
            throw new ArgumentOutOfRangeException(nameof(bitLength));

        var primeBits = bitLength / 2;
        while (true)
        {
            var p = GeneratePrime(primeBits);
            var q = GeneratePrime(primeBits);
            if (p == q) continue;

            var n = p * q;
            var phi = (p - 1) * (q - 1);
            var e = new BigInteger(65537);
            if (BigInteger.GreatestCommonDivisor(e, phi) != 1) continue;
            var d = ModInverse(e, phi);
            // Не принимаем ключ, если закрытая экспонента попадает в область,
            // где её можно восстановить классической атакой Винера.
            if (TryRecoverPrivateExponentByWiener(n, e, out _)) continue;
            return new RsaKeyPair(n, e, d);
        }
    }

    public BigInteger Encrypt(BigInteger message, RsaKeyPair key)
    {
        ValidateMessage(message, key.Modulus);
        return BigInteger.ModPow(message, key.PublicExponent, key.Modulus);
    }

    public BigInteger Decrypt(BigInteger cipherText, RsaKeyPair key)
    {
        ValidateMessage(cipherText, key.Modulus);
        return BigInteger.ModPow(cipherText, key.PrivateExponent, key.Modulus);
    }

    public bool TryRecoverPrivateExponentByWiener(
        BigInteger modulus,
        BigInteger publicExponent,
        out BigInteger privateExponent)
    {
        foreach (var (numerator, denominator) in ContinuedFractionConvergents(publicExponent, modulus))
        {
            if (numerator.IsZero || (publicExponent * denominator - 1) % numerator != 0)
                continue;

            var phi = (publicExponent * denominator - 1) / numerator;
            var sum = modulus - phi + 1;
            var discriminant = sum * sum - 4 * modulus;
            if (discriminant < 0) continue;
            var root = IntegerSquareRoot(discriminant);
            if (root * root != discriminant || (sum + root) % 2 != 0) continue;
            var p = (sum + root) / 2;
            var q = (sum - root) / 2;
            if (p * q != modulus) continue;

            privateExponent = denominator;
            return true;
        }

        privateExponent = BigInteger.Zero;
        return false;
    }

    private static void ValidateMessage(BigInteger value, BigInteger modulus)
    {
        if (value < 0 || value >= modulus)
            throw new ArgumentOutOfRangeException(nameof(value), "Сообщение должно лежать в диапазоне [0, n).");
    }

    private static BigInteger GeneratePrime(int bits)
    {
        while (true)
        {
            var bytes = new byte[(bits + 7) / 8];
            RandomNumberGenerator.Fill(bytes);
            bytes[0] |= 0x80;
            bytes[0] |= 0x01;
            var candidate = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
            if (IsProbablePrime(candidate, 40)) return candidate;
        }
    }

    private static bool IsProbablePrime(BigInteger value, int rounds)
    {
        if (value < 2) return false;
        int[] smallPrimes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
        foreach (var prime in smallPrimes)
        {
            if (value == prime) return true;
            if (value % prime == 0) return false;
        }

        var d = value - 1;
        var s = 0;
        while (d.IsEven) { d /= 2; s++; }
        var bytes = new byte[value.ToByteArray(isUnsigned: true, isBigEndian: true).Length];
        for (var round = 0; round < rounds; round++)
        {
            BigInteger a;
            do
            {
                RandomNumberGenerator.Fill(bytes);
                a = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
            } while (a < 2 || a >= value - 2);

            var x = BigInteger.ModPow(a, d, value);
            if (x == 1 || x == value - 1) continue;
            var passed = false;
            for (var r = 1; r < s; r++)
            {
                x = BigInteger.ModPow(x, 2, value);
                if (x == value - 1) { passed = true; break; }
            }
            if (!passed) return false;
        }
        return true;
    }

    private static BigInteger ModInverse(BigInteger value, BigInteger modulus)
    {
        var (gcd, x, _) = ExtendedGcd(value, modulus);
        if (gcd != 1) throw new InvalidOperationException("Обратный элемент не существует.");
        return (x % modulus + modulus) % modulus;
    }

    private static (BigInteger Gcd, BigInteger X, BigInteger Y) ExtendedGcd(BigInteger a, BigInteger b)
    {
        if (b == 0) return (a, 1, 0);
        var (gcd, x1, y1) = ExtendedGcd(b, a % b);
        return (gcd, y1, x1 - (a / b) * y1);
    }

    private static IEnumerable<(BigInteger Numerator, BigInteger Denominator)> ContinuedFractionConvergents(BigInteger numerator, BigInteger denominator)
    {
        var pMinus2 = BigInteger.Zero;
        var pMinus1 = BigInteger.One;
        var qMinus2 = BigInteger.One;
        var qMinus1 = BigInteger.Zero;
        while (denominator != 0)
        {
            var quotient = numerator / denominator;
            var p = quotient * pMinus1 + pMinus2;
            var q = quotient * qMinus1 + qMinus2;
            yield return (p, q);
            (numerator, denominator) = (denominator, numerator % denominator);
            (pMinus2, pMinus1) = (pMinus1, p);
            (qMinus2, qMinus1) = (qMinus1, q);
        }
    }

    private static BigInteger IntegerSquareRoot(BigInteger value)
    {
        if (value < 0) throw new ArgumentOutOfRangeException(nameof(value));
        if (value < 2) return value;
        var x = BigInteger.One << ((value.ToByteArray(isUnsigned: true).Length * 8 + 1) / 2);
        while (true)
        {
            var next = (x + value / x) / 2;
            if (next >= x) return x;
            x = next;
        }
    }
}
