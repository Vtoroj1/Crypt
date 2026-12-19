namespace Crypt.Lab3.FiniteField;

public sealed class ReducibleModulusException : InvalidOperationException
{
    public ReducibleModulusException(ushort modulus)
        : base($"Модуль 0x{modulus:X3} приводим над GF(2); операции поля GF(2^8) невозможны.")
    {
        Modulus = modulus;
    }

    public ushort Modulus { get; }
}

public sealed class Gf256
{
    public Gf256(ushort modulus)
    {
        if (modulus < 0x100 || modulus > 0x1FF)
            throw new ArgumentOutOfRangeException(nameof(modulus),
                "Модуль должен быть моническим полиномом степени 8 (значение 0x100..0x1FF).");

        Modulus = modulus;
        ReductionByte = (byte)(modulus & 0xFF);
        IsIrreducible = BinaryPolynomial.IsIrreducible(modulus);
    }

    public ushort Modulus { get; }
    public byte ReductionByte { get; }
    public bool IsIrreducible { get; }

    public byte Add(byte left, byte right) => (byte)(left ^ right);

    public byte Multiply(byte left, byte right)
    {
        EnsureField();
        byte a = left;
        byte b = right;
        byte result = 0;

        for (int i = 0; i < 8; i++)
        {
            if ((b & 1) != 0)
                result ^= a;

            bool highBit = (a & 0x80) != 0;
            a = (byte)(a << 1);
            if (highBit)
                a ^= ReductionByte;
            b >>= 1;
        }
        return result;
    }

    public byte Inverse(byte value)
    {
        EnsureField();
        if (value == 0)
            throw new DivideByZeroException("Нулевой элемент GF(2^8) не имеет обратного.");
        return Pow(value, 254);
    }

    public byte InverseOrZero(byte value)
    {
        EnsureField();
        return value == 0 ? (byte)0 : Inverse(value);
    }

    private byte Pow(byte value, int exponent)
    {
        byte result = 1;
        byte factor = value;
        int power = exponent;
        while (power > 0)
        {
            if ((power & 1) != 0)
                result = Multiply(result, factor);
            factor = Multiply(factor, factor);
            power >>= 1;
        }
        return result;
    }

    private void EnsureField()
    {
        if (!IsIrreducible)
            throw new ReducibleModulusException(Modulus);
    }
}
