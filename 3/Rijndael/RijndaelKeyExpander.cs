using Crypt.Interfaces;
using Crypt.Lab3.FiniteField;

namespace Crypt.Lab3.Rijndael;

public sealed class RijndaelKeyExpander : IKeyExpander
{
    private readonly int _blockSizeBytes;
    private readonly int _nb;
    private readonly Gf256 _field;
    private readonly RijndaelSBoxes _sBoxes;

    public RijndaelKeyExpander(int blockSizeBits, ushort modulus)
    {
        if (blockSizeBits is not (128 or 192 or 256))
            throw new ArgumentOutOfRangeException(nameof(blockSizeBits),
                "Размер блока должен быть 128, 192 или 256 бит.");

        _blockSizeBytes = blockSizeBits / 8;
        _nb = _blockSizeBytes / 4;
        _field = new Gf256(modulus);
        if (!_field.IsIrreducible)
            throw new ReducibleModulusException(modulus);
        _sBoxes = new RijndaelSBoxes(_field);
    }

    internal RijndaelKeyExpander(int blockSizeBytes, Gf256 field, RijndaelSBoxes sBoxes)
    {
        if (blockSizeBytes is not (16 or 24 or 32))
            throw new ArgumentOutOfRangeException(nameof(blockSizeBytes));
        _blockSizeBytes = blockSizeBytes;
        _nb = blockSizeBytes / 4;
        _field = field ?? throw new ArgumentNullException(nameof(field));
        _sBoxes = sBoxes ?? throw new ArgumentNullException(nameof(sBoxes));
        if (!_field.IsIrreducible)
            throw new ReducibleModulusException(_field.Modulus);
    }

    public byte[][] ExpandKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Длина ключа должна быть 128, 192 или 256 бит.", nameof(key));

        int nk = key.Length / 4;
        int rounds = Math.Max(_nb, nk) + 6;
        int totalWords = _nb * (rounds + 1);
        var words = new byte[totalWords][];

        for (int i = 0; i < nk; i++)
            words[i] = key.AsSpan(i * 4, 4).ToArray();

        byte rcon = 0x01;
        for (int word = nk; word < totalWords; word++)
        {
            byte[] temp = (byte[])words[word - 1].Clone();

            if (word % nk == 0)
            {
                RotateWord(temp);
                SubstituteWord(temp);
                temp[0] ^= rcon;
                rcon = _field.Multiply(rcon, 0x02);
            }
            else if (nk > 6 && word % nk == 4)
            {
                SubstituteWord(temp);
            }

            words[word] = new byte[4];
            for (int j = 0; j < 4; j++)
                words[word][j] = (byte)(words[word - nk][j] ^ temp[j]);
        }

        var roundKeys = new byte[rounds + 1][];
        for (int round = 0; round <= rounds; round++)
        {
            var roundKey = new byte[_blockSizeBytes];
            for (int column = 0; column < _nb; column++)
                Buffer.BlockCopy(words[round * _nb + column], 0, roundKey, column * 4, 4);
            roundKeys[round] = roundKey;
        }

        return roundKeys;
    }

    private void SubstituteWord(byte[] word)
    {
        byte[] sBox = _sBoxes.Direct;
        for (int i = 0; i < word.Length; i++)
            word[i] = sBox[word[i]];
    }

    private static void RotateWord(byte[] word)
    {
        byte first = word[0];
        word[0] = word[1];
        word[1] = word[2];
        word[2] = word[3];
        word[3] = first;
    }
}
