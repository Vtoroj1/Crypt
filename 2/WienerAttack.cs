using System;
using System.Collections.Generic;
using System.Numerics;

public sealed record WienerConvergent(
    int Index,
    BigInteger K,
    BigInteger D,
    BigInteger? PhiCandidate,
    bool IsValid);

public sealed record WienerResult(
    BigInteger N,
    BigInteger E,
    bool Success,
    BigInteger? FoundD,
    BigInteger? FoundPhi,
    BigInteger? P,
    BigInteger? Q,
    IReadOnlyList<WienerConvergent> Convergents);

public static class WienerAttack
{
    public static WienerResult Attack(BigInteger n, BigInteger e)
    {
        if (n <= 0 || e <= 0) throw new ArgumentException("n, e должны быть положительными");

        var coeffs = ContinuedFraction.Expand(e, n);
        var convs = ContinuedFraction.Convergents(coeffs);
        var log = new List<WienerConvergent>(convs.Count);

        BigInteger? foundD = null, foundPhi = null, foundP = null, foundQ = null;
        bool success = false;

        for (int i = 0; i < convs.Count; i++)
        {
            var (k, d) = convs[i];

            if (k == 0 || d == 0)
            {
                log.Add(new WienerConvergent(i, k, d, null, false));
                continue;
            }

            BigInteger edMinus1 = e * d - 1;
            if (edMinus1 < 0 || edMinus1 % k != 0)
            {
                log.Add(new WienerConvergent(i, k, d, null, false));
                continue;
            }

            BigInteger phiCand = edMinus1 / k;
            bool isValid = false;

            BigInteger s = n - phiCand + 1;
            BigInteger D = s * s - 4 * n;
            if (D >= 0)
            {
                BigInteger root = CryptoMath.ISqrt(D);
                if (root * root == D && ((s + root) & 1) == 0)
                {
                    BigInteger p = (s + root) / 2;
                    BigInteger q = (s - root) / 2;
                    if (p > 1 && q > 1 && p * q == n)
                    {
                        isValid = true;
                        if (!success)
                        {
                            success = true;
                            foundD = d;
                            foundPhi = phiCand;
                            foundP = p;
                            foundQ = q;
                        }
                    }
                }
            }

            log.Add(new WienerConvergent(i, k, d, phiCand, isValid));
        }

        return new WienerResult(n, e, success, foundD, foundPhi, foundP, foundQ, log);
    }
}