using Crypt.Interfaces;
using Crypt.Lab3.FiniteField;

namespace Crypt.Lab3.Rijndael;

public sealed class RijndaelAlgorithm : ISymmetricAlgorithm, IBlockSizeProvider
{
    private readonly Gf256 _field;
    private readonly RijndaelSBoxes _sBoxes;
    private readonly RijndaelKeyExpander _keyExpander;
    private readonly RijndaelRoundTransform _forwardRound;
    private readonly RijndaelRoundTransform _forwardFinalRound;
    private readonly RijndaelRoundTransform _inverseRound;
    private readonly RijndaelRoundTransform _inverseFinalRound;
    private byte[][]? _roundKeys;
    private int _keySizeBytes;

    public RijndaelAlgorithm(int blockSizeBits = 128, ushort modulus = 0x11B)
    {
        if (blockSizeBits is not (128 or 192 or 256))
            throw new ArgumentOutOfRangeException(nameof(blockSizeBits),
                "Размер блока должен быть 128, 192 или 256 бит.");

        _field = new Gf256(modulus);
        if (!_field.IsIrreducible)
            throw new ArgumentException($"Полином 0x{modulus:X3} приводим над GF(2).", nameof(modulus));

        BlockSizeBytes = blockSizeBits / 8;
        BlockSizeBits = blockSizeBits;
        Modulus = modulus;
        _sBoxes = new RijndaelSBoxes(_field);
        _keyExpander = new RijndaelKeyExpander(BlockSizeBytes, _field, _sBoxes);

        _forwardRound = new RijndaelRoundTransform(BlockSizeBytes, _field, _sBoxes, inverse: false, mixColumns: true);
        _forwardFinalRound = new RijndaelRoundTransform(BlockSizeBytes, _field, _sBoxes, inverse: false, mixColumns: false);
        _inverseRound = new RijndaelRoundTransform(BlockSizeBytes, _field, _sBoxes, inverse: true, mixColumns: true);
        _inverseFinalRound = new RijndaelRoundTransform(BlockSizeBytes, _field, _sBoxes, inverse: true, mixColumns: false);
    }

    public int BlockSizeBytes { get; }
    public int BlockSizeBits { get; }
    public ushort Modulus { get; }
    public int KeySizeBytes => _keySizeBytes;
    public int Rounds => _roundKeys?.Length - 1 ?? 0;

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Длина ключа должна быть 128, 192 или 256 бит.", nameof(key));

        byte[][] expanded = _keyExpander.ExpandKey((byte[])key.Clone());
        _roundKeys = expanded;
        _keySizeBytes = key.Length;
    }

    public byte[] Encrypt(byte[] block)
    {
        byte[][] keys = GetInitializedRoundKeys();
        ValidateBlock(block);

        byte[] state = Xor(block, keys[0]);
        for (int round = 1; round < keys.Length - 1; round++)
            state = _forwardRound.Transform(state, keys[round]);
        return _forwardFinalRound.Transform(state, keys[^1]);
    }

    public byte[] Decrypt(byte[] block)
    {
        byte[][] keys = GetInitializedRoundKeys();
        ValidateBlock(block);

        byte[] state = Xor(block, keys[^1]);
        for (int round = keys.Length - 2; round >= 1; round--)
            state = _inverseRound.Transform(state, keys[round]);
        return _inverseFinalRound.Transform(state, keys[0]);
    }

    public byte[][] GetRoundKeys()
    {
        byte[][] keys = GetInitializedRoundKeys();
        return keys.Select(key => (byte[])key.Clone()).ToArray();
    }

    public byte[] GetRoundKey(int round)
    {
        byte[][] keys = GetInitializedRoundKeys();
        if (round < 0 || round >= keys.Length)
            throw new ArgumentOutOfRangeException(nameof(round));
        return (byte[])keys[round].Clone();
    }

    private byte[][] GetInitializedRoundKeys() =>
        _roundKeys ?? throw new InvalidOperationException("Сначала необходимо установить ключ методом SetKey.");

    private void ValidateBlock(byte[] block)
    {
        ArgumentNullException.ThrowIfNull(block);
        if (block.Length != BlockSizeBytes)
            throw new ArgumentException($"Размер блока должен быть {BlockSizeBytes} байт; получено {block.Length}.", nameof(block));
    }

    private static byte[] Xor(byte[] left, byte[] right)
    {
        if (left.Length != right.Length)
            throw new ArgumentException("Длины блоков для XOR должны совпадать.");
        var result = new byte[left.Length];
        for (int i = 0; i < result.Length; i++)
            result[i] = (byte)(left[i] ^ right[i]);
        return result;
    }
}
