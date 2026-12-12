namespace CryptoLab4;

public static class PrimitiveRoots
{
    public static List<int> FindAll(int n, int[] spf)
    {
        if (n < 2)
            throw new ArgumentOutOfRangeException(nameof(n), "Требуется n >= 2.");

        if (!HasPrimitiveRoot(n, spf))
            return new List<int>();

        int phi = NumberTheory.EulerPhi(n, spf);
        if (phi == 1)
            return new List<int> {1};

        List<int> primeFactorsOfPhi = NumberTheory.DistinctPrimeFactors(phi, spf);
        int generator = FindOneGenerator(n, phi, primeFactorsOfPhi);
        if (generator == 0)
            throw new InvalidOperationException("Не удалось найти элемент порядка φ(n).");

        var roots = new SortedSet<int>();
        for (int exponent = 1; exponent < phi; exponent++)
        {
            if (NumberTheory.Gcd(exponent, phi) == 1)
                roots.Add((int)PowModInt(generator, exponent, n));
        }

        return roots.ToList();
    }

    public static bool HasPrimitiveRoot(int n, int[] spf)
    {
        if (n == 2 || n == 4)
            return true;

        var factors = new Dictionary<int, int>();
        int remaining = n;
        while (remaining > 1)
        {
            int p = spf[remaining];
            int power = 0;
            while (remaining % p == 0)
            {
                remaining /= p;
                power++;
            }
            factors[p] = power;
        }

        if (factors.Count == 1 && !factors.ContainsKey(2))
            return true;

        return factors.Count == 2
               && factors.TryGetValue(2, out int exponentOfTwo)
               && exponentOfTwo == 1
               && factors.Keys.Any(p => p != 2);
    }

    private static int FindOneGenerator(int n, int phi, List<int> primeFactorsOfPhi)
    {
        for (int candidate = 1; candidate < n; candidate++)
        {
            if (NumberTheory.Gcd(candidate, n) != 1)
                continue;
            if (PowModInt(candidate, phi, n) != 1)
                continue;

            bool hasFullOrder = true;
            foreach (int primeFactor in primeFactorsOfPhi)
            {
                if (PowModInt(candidate, phi / primeFactor, n) == 1)
                {
                    hasFullOrder = false;
                    break;
                }
            }

            if (hasFullOrder)
                return candidate;
        }

        return 0;
    }

    private static long PowModInt(long value, int exponent, int modulus)
    {
        long result = 1 % modulus;
        value %= modulus;
        while (exponent > 0)
        {
            if ((exponent & 1) != 0)
                result = result * value % modulus;
            value = value * value % modulus;
            exponent >>= 1;
        }
        return result;
    }

    public static (int NumbersWithRoots, long TotalRoots) ScanRange(int limit, int[] spf)
    {
        int numbersWithRoots = 0;
        long totalRoots = 0;

        for (int n = 2; n <= limit; n++)
        {
            if (!HasPrimitiveRoot(n, spf))
                continue;

            int phi = NumberTheory.EulerPhi(n, spf);
            int rootsCount = NumberTheory.EulerPhi(phi, spf);
            numbersWithRoots++;
            totalRoots += rootsCount;
        }

        return (numbersWithRoots, totalRoots);
    }
}
