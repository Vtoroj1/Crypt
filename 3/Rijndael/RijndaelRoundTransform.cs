using Crypt.Interfaces;
using Crypt.Lab3.FiniteField;

namespace Crypt.Lab3.Rijndael;

public sealed class RijndaelRoundTransform : IBlockCipher
{
    private readonly Gf256 _field;
    private readonly RijndaelSBoxes _sBoxes;
    private readonly int _nb;
    private readonly bool _inverse;
    private readonly bool _mixColumns;

    internal RijndaelRoundTransform(
        int blockSizeBytes, Gf256 field, RijndaelSBoxes sBoxes, bool inverse, bool mixColumns)
    {
        if (blockSizeBytes is not (16 or 24 or 32))
            throw new ArgumentOutOfRangeException(nameof(blockSizeBytes));
        _nb = blockSizeBytes / 4;
        _field = field ?? throw new ArgumentNullException(nameof(field));
        _sBoxes = sBoxes ?? throw new ArgumentNullException(nameof(sBoxes));
        _inverse = inverse;
        _mixColumns = mixColumns;
    }

    public byte[] Transform(byte[] inputBlock, byte[] roundKey)
    {
        ArgumentNullException.ThrowIfNull(inputBlock);
        ArgumentNullException.ThrowIfNull(roundKey);
        if (inputBlock.Length != _nb * 4)
            throw new ArgumentException($"Ожидается блок {_nb * 4} байт.", nameof(inputBlock));
        if (roundKey.Length != _nb * 4)
            throw new ArgumentException($"Раундовый ключ должен содержать {_nb * 4} байт.", nameof(roundKey));

        byte[] state = (byte[])inputBlock.Clone();
        if (!_inverse)
        {
            SubstituteBytes(state, _sBoxes.Direct);
            ShiftRows(state, inverse: false);
            if (_mixColumns)
                MixColumns(state, inverse: false);
            AddRoundKey(state, roundKey);
        }
        else
        {
            ShiftRows(state, inverse: true);
            SubstituteBytes(state, _sBoxes.Inverse);
            AddRoundKey(state, roundKey);
            if (_mixColumns)
                MixColumns(state, inverse: true);
        }
        return state;
    }

    private static void SubstituteBytes(byte[] state, byte[] table)
    {
        for (int i = 0; i < state.Length; i++)
            state[i] = table[state[i]];
    }

    private void ShiftRows(byte[] state, bool inverse)
    {
        int[] shifts = _nb == 8 ? [0, 1, 3, 4] : [0, 1, 2, 3];
        byte[] copy = (byte[])state.Clone();

        for (int row = 1; row < 4; row++)
        {
            int shift = shifts[row];
            for (int column = 0; column < _nb; column++)
            {
                int sourceColumn = inverse
                    ? (column - shift + _nb) % _nb
                    : (column + shift) % _nb;
                state[row + 4 * column] = copy[row + 4 * sourceColumn];
            }
        }
    }

    private void MixColumns(byte[] state, bool inverse)
    {
        for (int column = 0; column < _nb; column++)
        {
            int offset = column * 4;
            byte a0 = state[offset];
            byte a1 = state[offset + 1];
            byte a2 = state[offset + 2];
            byte a3 = state[offset + 3];

            if (!inverse)
            {
                state[offset] = (byte)(_field.Multiply(0x02, a0) ^ _field.Multiply(0x03, a1) ^ a2 ^ a3);
                state[offset + 1] = (byte)(a0 ^ _field.Multiply(0x02, a1) ^ _field.Multiply(0x03, a2) ^ a3);
                state[offset + 2] = (byte)(a0 ^ a1 ^ _field.Multiply(0x02, a2) ^ _field.Multiply(0x03, a3));
                state[offset + 3] = (byte)(_field.Multiply(0x03, a0) ^ a1 ^ a2 ^ _field.Multiply(0x02, a3));
            }
            else
            {
                state[offset] = (byte)(_field.Multiply(0x0E, a0) ^ _field.Multiply(0x0B, a1) ^
                                       _field.Multiply(0x0D, a2) ^ _field.Multiply(0x09, a3));
                state[offset + 1] = (byte)(_field.Multiply(0x09, a0) ^ _field.Multiply(0x0E, a1) ^
                                           _field.Multiply(0x0B, a2) ^ _field.Multiply(0x0D, a3));
                state[offset + 2] = (byte)(_field.Multiply(0x0D, a0) ^ _field.Multiply(0x09, a1) ^
                                           _field.Multiply(0x0E, a2) ^ _field.Multiply(0x0B, a3));
                state[offset + 3] = (byte)(_field.Multiply(0x0B, a0) ^ _field.Multiply(0x0D, a1) ^
                                           _field.Multiply(0x09, a2) ^ _field.Multiply(0x0E, a3));
            }
        }
    }

    private static void AddRoundKey(byte[] state, byte[] roundKey)
    {
        for (int i = 0; i < state.Length; i++)
            state[i] ^= roundKey[i];
    }
}
