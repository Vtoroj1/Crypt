using System.Globalization;
using System.Numerics;

namespace Crypt.Lab3.FiniteField;

public static class BinaryPolynomial
{
    public static int Degree(BigInteger value)
    {
        if (value.Sign < 0)
            throw new ArgumentOutOfRangeException(nameof(value), "Полином должен быть неотрицательным.");
        if (value.IsZero)
            return -1;

        int degree = -1;
        while (value > BigInteger.Zero)
        {
            value >>= 1;
            degree++;
        }
        return degree;
    }

    public static BigInteger Add(BigInteger left, BigInteger right) => left ^ right;

    public static (BigInteger Quotient, BigInteger Remainder) DivRem(
        BigInteger dividend, BigInteger divisor)
    {
        if (dividend.Sign < 0 || divisor.Sign < 0)
            throw new ArgumentOutOfRangeException(nameof(dividend), "Полиномы должны быть неотрицательными.");
        if (divisor.IsZero)
            throw new DivideByZeroException("Деление на нулевой полином невозможно.");

        BigInteger quotient = BigInteger.Zero;
        int divisorDegree = Degree(divisor);
        while (!dividend.IsZero && Degree(dividend) >= divisorDegree)
        {
            int shift = Degree(dividend) - divisorDegree;
            quotient ^= BigInteger.One << shift;
            dividend ^= divisor << shift;
        }
        return (quotient, dividend);
    }

    public static BigInteger Remainder(BigInteger dividend, BigInteger divisor) =>
        DivRem(dividend, divisor).Remainder;

    public static BigInteger Gcd(BigInteger left, BigInteger right)
    {
        while (!right.IsZero)
        {
            BigInteger remainder = Remainder(left, right);
            left = right;
            right = remainder;
        }
        return left;
    }

    public static BigInteger SquareModulo(BigInteger value, BigInteger modulus)
    {
        if (value.Sign < 0 || modulus.Sign <= 0)
            throw new ArgumentOutOfRangeException(nameof(value));

        BigInteger square = BigInteger.Zero;
        int bit = 0;
        BigInteger current = value;
        while (current > BigInteger.Zero)
        {
            if (!current.IsEven)
                square |= BigInteger.One << (2 * bit);
            current >>= 1;
            bit++;
        }
        return Remainder(square, modulus);
    }

    public static bool IsIrreducible(BigInteger polynomial)
    {
        int degree = Degree(polynomial);
        if (degree <= 0)
            return false;

        BigInteger x = Remainder(new BigInteger(2), polynomial);
        BigInteger power = x;

        for (int i = 1; i <= degree / 2; i++)
        {
            power = SquareModulo(power, polynomial);
            if (Gcd(power ^ x, polynomial) != BigInteger.One)
                return false;
        }

        power = x;
        for (int i = 0; i < degree; i++)
            power = SquareModulo(power, polynomial);

        return power == x;
    }

    public static IReadOnlyList<ushort> GetAllIrreducibleDegree8()
    {
        var result = new List<ushort>(30);
        for (int value = 0x100; value <= 0x1FF; value++)
            if (IsIrreducible(new BigInteger(value)))
                result.Add((ushort)value);
        return result;
    }

    public static IReadOnlyList<BigInteger> Factor(BigInteger polynomial)
    {
        if (polynomial.Sign <= 0)
            throw new ArgumentOutOfRangeException(nameof(polynomial), "Нужен ненулевой полином.");

        var factors = new List<BigInteger>();
        BigInteger remaining = polynomial;

        while (remaining > BigInteger.One)
        {
            int currentDegree = Degree(remaining);
            BigInteger foundFactor = BigInteger.Zero;

            for (int divisorDegree = 1;
                 divisorDegree <= currentDegree / 2 && foundFactor.IsZero;
                 divisorDegree++)
            {
                BigInteger coefficientLimit = BigInteger.One << divisorDegree;
                for (BigInteger low = BigInteger.Zero; low < coefficientLimit; low++)
                {
                    BigInteger candidate = (BigInteger.One << divisorDegree) | low;
                    if (IsIrreducible(candidate) && Remainder(remaining, candidate).IsZero)
                    {
                        foundFactor = candidate;
                        break;
                    }
                }
            }

            if (foundFactor.IsZero)
            {
                factors.Add(remaining);
                break;
            }

            do
            {
                factors.Add(foundFactor);
                remaining = DivRem(remaining, foundFactor).Quotient;
            }
            while (remaining > BigInteger.One && Remainder(remaining, foundFactor).IsZero);
        }

        return factors;
    }

    public static BigInteger ParseHex(string input)
    {
        string text = input.Trim();
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            text = text[2..];
        if (text.Length == 0)
            throw new FormatException("Не задано шестнадцатеричное значение.");
        return BigInteger.Parse("0" + text, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
    }

    public static string ToHex(BigInteger value) => "0x" + value.ToString("X", CultureInfo.InvariantCulture);
}
