using System;
using System.Collections.Generic;
using System.Numerics;

public static class CryptoMath
{
    private static BigInteger AbsB(BigInteger x) => x < 0 ? -x : x;

    public static BigInteger Mod(BigInteger a, BigInteger m)
    {
        if (m <= 0) throw new ArgumentException("mod должен быть положительным");
        BigInteger r = a % m;
        if (r < 0) r += m;
        return r;
    }

    private static BigInteger IntPow(BigInteger b, int e)
    {
        if (e < 0) throw new ArgumentException();
        BigInteger r = 1;
        while (e-- > 0) r *= b;
        return r;
    }

    //1. Символ Лежандра

    public static int Legendre(BigInteger a, BigInteger p)
    {
        if (p <= 2 || (p & 1) == 0)
            throw new ArgumentException("p должен быть нечетным простым > 2");
        a = Mod(a, p);
        if (a == 0) return 0;
        BigInteger r = ModPow(a, (p - 1) / 2, p);
        if (r == 1) return 1;
        if (r == p - 1) return -1;
        throw new ArgumentException("p не простое");
    }

    //2. Символ Якоби

    public static int Jacobi(BigInteger a, BigInteger n)
    {
        if (n <= 0 || (n & 1) == 0)
            throw new ArgumentException("n должен быть положительным нечетным");
        a = Mod(a, n);
        int result = 1;
        while (a != 0)
        {
            while ((a & 1) == 0)
            {
                a >>= 1;
                BigInteger n8 = n & 7;
                if (n8 == 3 || n8 == 5) result = -result;
            }
            BigInteger tmp = a; a = n; n = tmp;
            if ((a & 3) == 3 && (n & 3) == 3) result = -result;
            a %= n;
        }
        return n == 1 ? result : 0;
    }

    //3. НОД - классический Евклид

    public static BigInteger GcdEuclid(BigInteger a, BigInteger b)
    {
        a = AbsB(a); b = AbsB(b);
        while (b != 0) { BigInteger t = a % b; a = b; b = t; }
        return a;
    }

    //4. Расширенный Евклид + Безу

    public static (BigInteger g, BigInteger x, BigInteger y) GcdExtended(BigInteger a, BigInteger b)
    {
        BigInteger sa = a < 0 ? -1 : 1;
        BigInteger sb = b < 0 ? -1 : 1;
        a = AbsB(a); b = AbsB(b);
        BigInteger oldr = a, r = b;
        BigInteger oldx = 1, x = 0;
        BigInteger oldy = 0, y = 1;
        while (r != 0)
        {
            BigInteger q = oldr / r;
            (oldr, r) = (r, oldr - q * r);
            (oldx, x) = (x, oldx - q * x);
            (oldy, y) = (y, oldy - q * y);
        }
        return (oldr, sa * oldx, sb * oldy);
    }

    //5. Бинарный Евклид

    public static BigInteger GcdBinary(BigInteger a, BigInteger b)
    {
        a = AbsB(a); b = AbsB(b);
        if (a == 0) return b;
        if (b == 0) return a;
        int shift = 0;
        while (((a & 1) == 0) && ((b & 1) == 0)) { a >>= 1; b >>= 1; shift++; }
        while ((a & 1) == 0) a >>= 1;
        while (b != 0)
        {
            while ((b & 1) == 0) b >>= 1;
            if (a > b) { BigInteger t = a; a = b; b = t; }
            b -= a;
        }
        return a << shift;
    }

    //6. Возведение в степень по модулю

    public static BigInteger ModPow(BigInteger a, BigInteger e, BigInteger m)
    {
        if (m <= 0) throw new ArgumentException("mod должен быть положительным");
        if (e < 0)  throw new ArgumentException("степень должна быть неотрицательной");
        if (m == 1) return 0;
        a = Mod(a, m);
        BigInteger result = 1;
        while (e > 0)
        {
            if ((e & 1) == 1) result = (result * a) % m;
            a = (a * a) % m;
            e >>= 1;
        }
        return result;
    }

    //7a. Ф Эйлера - по определению

    public static BigInteger PhiByDefinition(BigInteger n)
    {
        if (n <= 0) throw new ArgumentException();
        if (n == 1) return 1;
        BigInteger count = 0;
        for (BigInteger k = 1; k <= n; k++)
            if (GcdEuclid(k, n) == 1) count++;
        return count;
    }

    //Факторизация

    public static List<(BigInteger p, int a)> Factorize(BigInteger n)
    {
        if (n <= 0) throw new ArgumentException();
        var result = new List<(BigInteger p, int a)>();
        if (n == 1) return result;
        BigInteger d = 2;
        while (d * d <= n)
        {
            if (n % d == 0)
            {
                int c = 0;
                while (n % d == 0) { n /= d; c++; }
                result.Add((d, c));
            }
            d = (d == 2) ? 3 : d + 2;
        }
        if (n > 1) result.Add((n, 1));
        return result;
    }

    //7b. Ф Эйлера - через каноническое разложение

    public static BigInteger PhiByFactorization(BigInteger n)
    {
        if (n <= 0) throw new ArgumentException();
        if (n == 1) return 1;
        BigInteger phi = 1;
        foreach (var (p, a) in Factorize(n))
            phi *= IntPow(p, a - 1) * (p - 1);
        return phi;
    }

    //7c. Ф Эйлера - через дискретное преобразование Фурье

    public static BigInteger PhiByDft(BigInteger n)
    {
        if (n <= 0) throw new ArgumentException();
        if (n > 100000) throw new ArgumentException("n слишком большой");
        int N = (int)n;
        double twoPi = 2.0 * Math.PI;
        double sum = 0.0;
        for (int k = 1; k <= N; k++)
            sum += (double)GcdEuclid(k, n) * Math.Cos(twoPi * k / N);
        return (BigInteger)Math.Round(sum, MidpointRounding.AwayFromZero);
    }

    //8. Функция Кармайкла

    public static BigInteger Carmichael(BigInteger n)
    {
        if (n <= 0) throw new ArgumentException();
        if (n == 1) return 1;
        BigInteger result = 1;
        foreach (var (p, a) in Factorize(n))
        {
            BigInteger lp;
            if (p == 2)
            {
                if (a == 1) lp = 1;
                else if (a == 2) lp = 2;
                else lp = IntPow(2, a - 2);
            }
            else
            {
                lp = IntPow(p, a - 1) * (p - 1);
            }
            result = Lcm(result, lp);
        }
        return result;
    }

    public static BigInteger Lcm(BigInteger a, BigInteger b)
    {
        if (a == 0 || b == 0) return 0;
        return a / GcdEuclid(a, b) * b;
    }

    public static BigInteger ISqrt(BigInteger n)
{
    if (n < 0) throw new ArgumentException("n должен быть неотрицательным");
    if (n < 2) return n;
    int bitLen = (int)n.GetBitLength();
    BigInteger x = BigInteger.One << ((bitLen + 1) / 2);
    BigInteger y = (x + n / x) >> 1;
    while (y < x)
    {
        x = y;
        y = (x + n / x) >> 1;
    }
    return x;
}
}