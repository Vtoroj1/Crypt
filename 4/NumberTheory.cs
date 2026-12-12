using System.Numerics;

namespace CryptoLab4;

public static class NumberTheory
{
    public static BigInteger PowMod(BigInteger value, BigInteger exponent, BigInteger modulus)
    {
        if (modulus <= 0)
            throw new ArgumentOutOfRangeException(nameof(modulus), "Модуль должен быть положительным.");
        if (exponent < 0)
            throw new ArgumentOutOfRangeException(nameof(exponent), "Показатель степени не может быть отрицательным.");

        value %= modulus;
        if (value < 0)
            value += modulus;

        BigInteger result = BigInteger.One % modulus;
        while (exponent > 0)
        {
            if (!exponent.IsEven)
                result = (result * value) % modulus;

            value = (value * value) % modulus;
            exponent >>= 1;
        }

        return result;
    }

    public static int Gcd(int a, int b)
    {
        while (b != 0)
        {
            int remainder = a % b;
            a = b;
            b = remainder;
        }
        return Math.Abs(a);
    }

    public static int[] BuildSmallestPrimeFactorTable(int limit)
    {
        if (limit < 1)
            throw new ArgumentOutOfRangeException(nameof(limit));

        int[] spf = new int[limit + 1];
        for (int i = 2; i <= limit; i++)
        {
            if (spf[i] != 0)
                continue;

            spf[i] = i;
            if ((long)i * i > limit)
                continue;

            for (int j = i * i; j <= limit; j += i)
            {
                if (spf[j] == 0)
                    spf[j] = i;
            }
        }

        if (limit >= 1)
            spf[1] = 1;
        return spf;
    }

    public static int EulerPhi(int n, int[] spf)
    {
        if (n < 1)
            throw new ArgumentOutOfRangeException(nameof(n));
        if (n == 1)
            return 1;

        int result = n;
        int remaining = n;
        while (remaining > 1)
        {
            int prime = spf[remaining];
            result = result / prime * (prime - 1);
            while (remaining % prime == 0)
                remaining /= prime;
        }
        return result;
    }

    public static List<int> DistinctPrimeFactors(int n, int[] spf)
    {
        var result = new List<int>();
        int remaining = n;
        while (remaining > 1)
        {
            int prime = spf[remaining];
            result.Add(prime);
            while (remaining % prime == 0)
                remaining /= prime;
        }
        return result;
    }

    public static string ToHex(BigInteger value)
    {
        if (value < 0)
            throw new ArgumentOutOfRangeException(nameof(value));
        if (value == 0)
            return "00";
        return Convert.ToHexString(value.ToByteArray(isUnsigned: true, isBigEndian: true));
    }
}
