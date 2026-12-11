using System;
using System.Numerics;

public interface IProbabilisticPrimalityTest
{
    bool IsProbablePrime(BigInteger n, double minProbability);
}

public enum PrimalityTestType { Fermat, SolovayStrassen, MillerRabin }

public abstract class PrimalityTestBase : IProbabilisticPrimalityTest
{
    protected readonly Random Rng;

    protected PrimalityTestBase(Random? rng = null) { Rng = rng ?? new Random(); }

    public bool IsProbablePrime(BigInteger n, double minProbability)
    {
        if (minProbability < 0.5 || minProbability >= 1.0)
            throw new ArgumentOutOfRangeException(nameof(minProbability),
                "minProbability должен быть в [0.5, 1)");

        if (n < 2) return false;
        if (n == 2 || n == 3) return true;
        if ((n & 1) == 0) return false;

        int rounds = ComputeRounds(minProbability);
        for (int i = 0; i < rounds; i++)
            if (!SingleRound(n)) return false;
        return true;
    }

    protected abstract bool SingleRound(BigInteger n);
    protected abstract double OneRoundErrorBound();

    protected int ComputeRounds(double minProbability)
    {
        double eps = OneRoundErrorBound();
        double t = Math.Log(1.0 - minProbability) / Math.Log(eps);
        int rounds = (int)Math.Ceiling(t);
        return Math.Max(1, rounds);
    }

    protected BigInteger RandomBase(BigInteger n)
    {
        if (n <= 4) throw new ArgumentException("n должен быть > 4");
        BigInteger range = n - 3;
        int byteCount = (int)((range.GetBitLength() + 7) / 8);
        byte[] buf = new byte[byteCount];
        while (true)
        {
            Rng.NextBytes(buf);
            BigInteger r = new BigInteger(buf, isUnsigned: true);
            if (r < range) return 2 + r;
        }
    }
}

//Ферма
public sealed class FermatTest : PrimalityTestBase
{
    public FermatTest(Random? rng = null) : base(rng) { }
    protected override double OneRoundErrorBound() => 0.5;

    protected override bool SingleRound(BigInteger n)
    {
        BigInteger a = RandomBase(n);
        return CryptoMath.ModPow(a, n - 1, n) == 1;
    }
}

//Соловей–Штрассен
public sealed class SolovayStrassenTest : PrimalityTestBase
{
    public SolovayStrassenTest(Random? rng = null) : base(rng) { }
    protected override double OneRoundErrorBound() => 0.5;

    protected override bool SingleRound(BigInteger n)
    {
        BigInteger a = RandomBase(n);
        int jac = CryptoMath.Jacobi(a, n);
        if (jac == 0) return false;
        BigInteger r = CryptoMath.ModPow(a, (n - 1) / 2, n);
        BigInteger expected = (jac == 1) ? 1 : n - 1;
        return r == expected;
    }
}

//Миллер–Рабин
public sealed class MillerRabinTest : PrimalityTestBase
{
    public MillerRabinTest(Random? rng = null) : base(rng) { }
    protected override double OneRoundErrorBound() => 0.25;

    protected override bool SingleRound(BigInteger n)
    {
        BigInteger a = RandomBase(n);
        BigInteger d = n - 1;
        int s = 0;
        while ((d & 1) == 0) { d >>= 1; s++; }

        BigInteger x = CryptoMath.ModPow(a, d, n);
        if (x == 1 || x == n - 1) return true;
        for (int i = 1; i < s; i++)
        {
            x = (x * x) % n;
            if (x == n - 1) return true;
        }
        return false;
    }
}

public static class PrimalityTestFactory
{
    public static IProbabilisticPrimalityTest Create(PrimalityTestType type, Random? rng = null)
    {
        return type switch
        {
            PrimalityTestType.Fermat => new FermatTest(rng),
            PrimalityTestType.SolovayStrassen => new SolovayStrassenTest(rng),
            PrimalityTestType.MillerRabin => new MillerRabinTest(rng),
            _ => throw new ArgumentOutOfRangeException(nameof(type))
        };
    }
}