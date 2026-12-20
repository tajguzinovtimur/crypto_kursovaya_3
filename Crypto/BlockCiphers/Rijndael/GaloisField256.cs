namespace CryptoCourseProject.Crypto.BlockCiphers.Rijndael;

public static class GaloisField256
{
    private const byte ReductionPolynomial = 0x1B;

    public static byte Multiply(byte left, byte right)
    {
        byte result = 0;
        var a = left;
        var b = right;
        for (var bit = 0; bit < 8; bit++)
        {
            if ((b & 1) != 0) result ^= a;
            var highBit = (a & 0x80) != 0;
            a <<= 1;
            if (highBit) a ^= ReductionPolynomial;
            b >>= 1;
        }
        return result;
    }

    public static byte Power(byte value, int exponent)
    {
        if (exponent < 0) throw new ArgumentOutOfRangeException(nameof(exponent));
        byte result = 1;
        var factor = value;
        while (exponent > 0)
        {
            if ((exponent & 1) != 0) result = Multiply(result, factor);
            factor = Multiply(factor, factor);
            exponent >>= 1;
        }
        return result;
    }

    public static byte MultiplicativeInverse(byte value)
    {
        if (value == 0) throw new ArgumentOutOfRangeException(nameof(value), "Нулевой элемент не имеет обратного.");
        return Power(value, 254);
    }
}
