using Crypt.Lab3.FiniteField;

namespace Crypt.Lab3.Rijndael;

internal sealed class RijndaelSBoxes
{
    private readonly Gf256 _field;
    private readonly Lazy<byte[]> _direct;
    private readonly Lazy<byte[]> _inverse;

    public RijndaelSBoxes(Gf256 field)
    {
        _field = field ?? throw new ArgumentNullException(nameof(field));
        _direct = new Lazy<byte[]>(BuildDirect, LazyThreadSafetyMode.ExecutionAndPublication);
        _inverse = new Lazy<byte[]>(BuildInverse, LazyThreadSafetyMode.ExecutionAndPublication);
    }

    public byte[] Direct => _direct.Value;
    public byte[] Inverse => _inverse.Value;

    private byte[] BuildDirect()
    {
        var table = new byte[256];
        for (int i = 0; i < table.Length; i++)
        {
            byte value = _field.InverseOrZero((byte)i);
            table[i] = (byte)(value ^ RotateLeft(value, 1) ^ RotateLeft(value, 2) ^
                              RotateLeft(value, 3) ^ RotateLeft(value, 4) ^ 0x63);
        }
        return table;
    }

    private byte[] BuildInverse()
    {
        var table = new byte[256];
        for (int i = 0; i < table.Length; i++)
        {
            byte value = (byte)i;
            byte inverseAffine = (byte)(RotateLeft(value, 1) ^ RotateLeft(value, 3) ^
                                        RotateLeft(value, 6) ^ 0x05);
            table[i] = _field.InverseOrZero(inverseAffine);
        }
        return table;
    }

    private static byte RotateLeft(byte value, int count) =>
        (byte)((value << count) | (value >> (8 - count)));
}
