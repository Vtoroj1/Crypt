using System;
using System.Collections.Generic;
using System.Numerics;

public static class ContinuedFraction
{
    public static List<BigInteger> Expand(BigInteger num, BigInteger den)
    {
        if (den == 0) throw new ArgumentException("знаменатель не должен быть 0");
        if (den < 0) { num = -num; den = -den; }
        var coeffs = new List<BigInteger>();
        while (den != 0)
        {
            BigInteger a = num / den;
            coeffs.Add(a);
            BigInteger r = num - a * den;
            num = den;
            den = r;
        }
        return coeffs;
    }

    public static List<(BigInteger P, BigInteger Q)> Convergents(List<BigInteger> coeffs)
    {
        var result = new List<(BigInteger, BigInteger)>(coeffs.Count);
        BigInteger pPrev2 = 0, pPrev1 = 1;
        BigInteger qPrev2 = 1, qPrev1 = 0;
        foreach (var a in coeffs)
        {
            BigInteger p = a * pPrev1 + pPrev2;
            BigInteger q = a * qPrev1 + qPrev2;
            result.Add((p, q));
            (pPrev2, pPrev1) = (pPrev1, p);
            (qPrev2, qPrev1) = (qPrev1, q);
        }
        return result;
    }
}