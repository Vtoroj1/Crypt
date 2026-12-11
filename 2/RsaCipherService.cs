using System;
using System.Collections.Generic;
using System.Numerics;

public sealed class RsaCipherService
{
    public enum PrimalityTest { Fermat, SolovayStrassen, MillerRabin }

    public sealed record RsaPublicKey (BigInteger N, BigInteger E);
    public sealed record RsaPrivateKey(BigInteger N, BigInteger D);

    public sealed record RsaKeyPair(
        RsaPublicKey Public,
        RsaPrivateKey Private,
        BigInteger P, BigInteger Q,
        BigInteger Phi, BigInteger Lambda);

    public sealed class KeyGenerator
    {
        private readonly PrimalityTest _test;
        private readonly double _minProbability;
        private readonly int _bitLength;
        private readonly Random _rng;
        private readonly IProbabilisticPrimalityTest _primalityTest;

        public KeyGenerator(PrimalityTest test, double minProbability, int bitLength, Random rng)
        {
            if (minProbability < 0.5 || minProbability >= 1.0)
                throw new ArgumentOutOfRangeException(nameof(minProbability));
            if (bitLength < 32)
                throw new ArgumentOutOfRangeException(nameof(bitLength));
            _test = test;
            _minProbability = minProbability;
            _bitLength = bitLength;
            _rng = rng ?? new Random();
            _primalityTest = PrimalityTestFactory.Create(MapTest(test), _rng);
        }

        public RsaKeyPair Generate()
        {
            while (true)
            {
                BigInteger p = GeneratePrime();
                BigInteger q = GeneratePrime();
                if (p == q) continue;

                BigInteger n = p * q;

                BigInteger fourthRoot = CryptoMath.ISqrt(CryptoMath.ISqrt(n));
                if (BigInteger.Abs(p - q) <= 2 * fourthRoot) continue;

                BigInteger phi = (p - 1) * (q - 1);
                BigInteger lambda = CryptoMath.Lcm(p - 1, q - 1);

                BigInteger e = 65537;
                for (int tries = 0; tries < 1000; tries++)
                {
                    if (CryptoMath.GcdEuclid(e, lambda) == 1) break;
                    e += 2;
                }

                var (g, dRaw, _) = CryptoMath.GcdExtended(e, phi);
                if (g != 1) continue;
                BigInteger d = CryptoMath.Mod(dRaw, phi);

                if (d <= 2 * fourthRoot) continue;

                return new RsaKeyPair(
                    new RsaPublicKey (n, e),
                    new RsaPrivateKey(n, d),
                    p, q, phi, lambda);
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

        private static PrimalityTestType MapTest(PrimalityTest t) => t switch
        {
            PrimalityTest.Fermat => PrimalityTestType.Fermat,
            PrimalityTest.SolovayStrassen => PrimalityTestType.SolovayStrassen,
            PrimalityTest.MillerRabin => PrimalityTestType.MillerRabin,
            _ => throw new ArgumentOutOfRangeException(nameof(t))
        };
    }

    private readonly Random _rng;
    public KeyGenerator KeyGen { get; }

    public RsaCipherService(PrimalityTest test, double minProbability, int bitLength, Random? rng = null)
    {
        _rng = rng ?? new Random();
        KeyGen = new KeyGenerator(test, minProbability, bitLength, _rng);
    }

    public BigInteger Encrypt(BigInteger m, RsaPublicKey k)
    {
        if (m < 0 || m >= k.N) throw new ArgumentException("m должен быть в [0, n)");
        return CryptoMath.ModPow(m, k.E, k.N);
    }

    public BigInteger Decrypt(BigInteger c, RsaPrivateKey k)
    {
        if (c < 0 || c >= k.N) throw new ArgumentException("c должен быть в [0, n)");
        return CryptoMath.ModPow(c, k.D, k.N);
    }

    public byte[] Encrypt(byte[] data, RsaPublicKey k)
    {
        if (data == null) throw new ArgumentNullException(nameof(data));
        int bitLen = (int)k.N.GetBitLength();
        int blockLen = (bitLen - 1) / 8;
        int cipherBlockLen = (bitLen + 7) / 8;

        byte[] withHeader = new byte[4 + data.Length];
        withHeader[0] = (byte)(data.Length >> 24);
        withHeader[1] = (byte)(data.Length >> 16);
        withHeader[2] = (byte)(data.Length >> 8);
        withHeader[3] = (byte) data.Length;
        Buffer.BlockCopy(data, 0, withHeader, 4, data.Length);

        int numChunks = (withHeader.Length + blockLen - 1) / blockLen;
        byte[] padded = new byte[numChunks * blockLen];
        Buffer.BlockCopy(withHeader, 0, padded, 0, withHeader.Length);

        byte[] output = new byte[numChunks * cipherBlockLen];
        byte[] chunk  = new byte[blockLen];
        for (int i = 0; i < numChunks; i++)
        {
            Buffer.BlockCopy(padded, i * blockLen, chunk, 0, blockLen);
            var m = new BigInteger(chunk, isUnsigned: true, isBigEndian: true);
            var c = CryptoMath.ModPow(m, k.E, k.N);
            byte[] cBytes = ToFixedBigEndian(c, cipherBlockLen);
            Buffer.BlockCopy(cBytes, 0, output, i * cipherBlockLen, cipherBlockLen);
        }
        return output;
    }

    public byte[] Decrypt(byte[] data, RsaPrivateKey k)
    {
        if (data == null) throw new ArgumentNullException(nameof(data));
        int bitLen = (int)k.N.GetBitLength();
        int blockLen = (bitLen - 1) / 8;
        int cipherBlockLen = (bitLen + 7) / 8;
        if (data.Length % cipherBlockLen != 0)
            throw new ArgumentException("длина c должна делиться на длину блока");

        int numChunks = data.Length / cipherBlockLen;
        byte[] padded = new byte[numChunks * blockLen];
        byte[] chunk  = new byte[cipherBlockLen];
        for (int i = 0; i < numChunks; i++)
        {
            Buffer.BlockCopy(data, i * cipherBlockLen, chunk, 0, cipherBlockLen);
            var c = new BigInteger(chunk, isUnsigned: true, isBigEndian: true);
            var m = CryptoMath.ModPow(c, k.D, k.N);
            byte[] mBytes = ToFixedBigEndian(m, blockLen);
            Buffer.BlockCopy(mBytes, 0, padded, i * blockLen, blockLen);
        }

        int length = (padded[0] << 24) | (padded[1] << 16) | (padded[2] << 8) | padded[3];
        if (length < 0 || length > padded.Length - 4)
            throw new InvalidOperationException("неправильный c");
        byte[] result = new byte[length];
        Buffer.BlockCopy(padded, 4, result, 0, length);
        return result;
    }

    private static byte[] ToFixedBigEndian(BigInteger x, int length)
    {
        byte[] raw = x.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length == length) return raw;
        if (raw.Length > length)
            throw new InvalidOperationException($"не вмещается в {length} байт");
        byte[] result = new byte[length];
        Buffer.BlockCopy(raw, 0, result, length - raw.Length, raw.Length);
        return result;
    }
}