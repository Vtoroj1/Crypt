using System;
using System.Numerics;

public sealed record WienerVulnerableKeyPair(
    BigInteger N, BigInteger E, BigInteger D, BigInteger Phi,
    BigInteger P, BigInteger Q);

public sealed class WienerVulnerableKeyGenerator
{
    private readonly RsaCipherService.PrimalityTest _test;
    private readonly double _minProbability;
    private readonly int _bitLength;
    private readonly int _dBits;
    private readonly Random _rng;
    private readonly IProbabilisticPrimalityTest _primalityTest;

    public WienerVulnerableKeyGenerator(
        RsaCipherService.PrimalityTest test,
        double minProbability,
        int bitLength,
        int dBits,
        Random? rng = null)
    {
        if (minProbability < 0.5 || minProbability >= 1.0)
            throw new ArgumentOutOfRangeException(nameof(minProbability));
        if (bitLength < 32 || dBits < 2 || dBits >= bitLength / 2)
            throw new ArgumentOutOfRangeException("неверный bitLength или dBits");
        _test = test;
        _minProbability = minProbability;
        _bitLength = bitLength;
        _dBits = dBits;
        _rng = rng ?? new Random();
        _primalityTest = PrimalityTestFactory.Create(MapTest(test), _rng);
    }

    public WienerVulnerableKeyPair Generate()
    {
        while (true)
        {
            BigInteger p = GeneratePrime();
            BigInteger q = GeneratePrime();
            if (p == q) continue;

            BigInteger n   = p * q;
            BigInteger phi = (p - 1) * (q - 1);

            BigInteger boundByN = CryptoMath.ISqrt(CryptoMath.ISqrt(n)) / 3;
            BigInteger boundByBits = (BigInteger.One << _dBits) - 1;
            BigInteger bound = BigInteger.Min(boundByN, boundByBits);
            if (bound < 3) continue;

            for (int attempt = 0; attempt < 100; attempt++)
            {
                BigInteger d = RandomBigInteger(3, bound + 1);
                if ((d & 1) == 0) d += 1;
                if (d > bound) continue;
                if (CryptoMath.GcdEuclid(d, phi) != 1) continue;

                var (g, eRaw, _) = CryptoMath.GcdExtended(d, phi);
                if (g != 1) continue;
                BigInteger e = CryptoMath.Mod(eRaw, phi);
                if (e <= 1) continue;

                return new WienerVulnerableKeyPair(n, e, d, phi, p, q);
            }
        }
    }

    private BigInteger GeneratePrime()
    {
        int byteCount = (_bitLength + 7) / 8;
        int excess = byteCount * 8 - _bitLength;
        byte[] buf = new byte[byteCount];
        while (true)
        {
            _rng.NextBytes(buf);
            buf[0] &= (byte)(0xFF >> excess);
            buf[0] |= (byte)(0x80 >> excess);
            buf[byteCount - 1] |= 1;
            var candidate = new BigInteger(buf, isUnsigned: true, isBigEndian: true);
            if (_primalityTest.IsProbablePrime(candidate, _minProbability))
                return candidate;
        }
    }

    private BigInteger RandomBigInteger(BigInteger lo, BigInteger hiExclusive)
    {
        BigInteger range = hiExclusive - lo;
        int bytes = (int)((range.GetBitLength() + 7) / 8);
        byte[] buf = new byte[bytes];
        while (true)
        {
            _rng.NextBytes(buf);
            BigInteger r = new BigInteger(buf, isUnsigned: true, isBigEndian: true);
            if (r < range) return lo + r;
        }
    }

    private static PrimalityTestType MapTest(RsaCipherService.PrimalityTest t) => t switch
    {
        RsaCipherService.PrimalityTest.Fermat => PrimalityTestType.Fermat,
        RsaCipherService.PrimalityTest.SolovayStrassen => PrimalityTestType.SolovayStrassen,
        RsaCipherService.PrimalityTest.MillerRabin => PrimalityTestType.MillerRabin,
        _ => throw new ArgumentOutOfRangeException(nameof(t))
    };
}