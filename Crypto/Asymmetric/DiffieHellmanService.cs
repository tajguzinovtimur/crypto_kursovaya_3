using System.Numerics;
using System.Security.Cryptography;

namespace CryptoCourseProject.Crypto.Asymmetric;

public sealed record DiffieHellmanParameters(BigInteger Prime, BigInteger Generator);

public sealed record DiffieHellmanKeyExchange(
    DiffieHellmanParameters Parameters,
    BigInteger PrivateKey,
    BigInteger PublicKey);

public sealed class DiffieHellmanService
{
    public DiffieHellmanParameters CreateParameters(int bitLength = 2048)
    {
        if (bitLength < 256) throw new ArgumentOutOfRangeException(nameof(bitLength));
        var prime = GenerateSafePrime(bitLength);
        return new DiffieHellmanParameters(prime, 2);
    }

    public DiffieHellmanKeyExchange CreateKeyExchange(DiffieHellmanParameters parameters)
    {
        var privateKey = RandomBelow(parameters.Prime - 3) + 2;
        var publicKey = BigInteger.ModPow(parameters.Generator, privateKey, parameters.Prime);
        return new DiffieHellmanKeyExchange(parameters, privateKey, publicKey);
    }

    public BigInteger DeriveSharedSecret(DiffieHellmanKeyExchange own, BigInteger otherPublicKey)
    {
        if (otherPublicKey <= 1 || otherPublicKey >= own.Parameters.Prime)
            throw new ArgumentOutOfRangeException(nameof(otherPublicKey));
        return BigInteger.ModPow(otherPublicKey, own.PrivateKey, own.Parameters.Prime);
    }

    public byte[] DeriveSymmetricKey(BigInteger sharedSecret, int keyLengthBytes = 16)
    {
        if (sharedSecret <= 0)
            throw new ArgumentOutOfRangeException(nameof(sharedSecret));
        if (keyLengthBytes is not (16 or 24 or 32))
            throw new ArgumentOutOfRangeException(nameof(keyLengthBytes), "Длина ключа должна быть 16, 24 или 32 байта.");

        var secretBytes = sharedSecret.ToByteArray(isUnsigned: true, isBigEndian: true);
        var digest = SHA256.HashData(secretBytes);
        return digest[..keyLengthBytes];
    }

    private static BigInteger GenerateSafePrime(int bits)
    {
        while (true)
        {
            var q = GeneratePrime(bits - 1);
            var p = 2 * q + 1;
            if (IsProbablePrime(p, 32)) return p;
        }
    }

    private static BigInteger GeneratePrime(int bits)
    {
        while (true)
        {
            var bytes = new byte[(bits + 7) / 8];
            RandomNumberGenerator.Fill(bytes);
            bytes[0] |= 0x80;
            bytes[0] |= 1;
            var candidate = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
            if (IsProbablePrime(candidate, 32)) return candidate;
        }
    }

    private static BigInteger RandomBelow(BigInteger upperExclusive)
    {
        var bytes = upperExclusive.ToByteArray(isUnsigned: true, isBigEndian: true);
        BigInteger value;
        do
        {
            RandomNumberGenerator.Fill(bytes);
            value = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
        } while (value >= upperExclusive);
        return value;
    }

    private static bool IsProbablePrime(BigInteger value, int rounds)
    {
        if (value < 2) return false;
        if (value % 2 == 0) return value == 2;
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
}
