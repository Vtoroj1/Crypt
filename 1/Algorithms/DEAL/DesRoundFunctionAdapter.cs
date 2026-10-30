using System;
using Crypt.Algorithms.DES;
using Crypt.Interfaces;

namespace Crypt.Algorithms.DEAL
{
    public class DesRoundFunctionAdapter : IBlockCipher
    {
        private const int ExpectedInputBytes = 8;
        private const int ExpectedKeyBytes = 8;

        [ThreadStatic]
        private static ISymmetricAlgorithm _des;
        
        [ThreadStatic]
        private static byte[] _lastKey;

        public byte[] Transform(byte[] inputBlock, byte[] roundKey)
        {

            if (inputBlock == null || roundKey == null)
                throw new ArgumentNullException();
            if (inputBlock.Length != ExpectedInputBytes || roundKey.Length != ExpectedKeyBytes)
                throw new ArgumentException("Неверный размер блока или ключа.");

            if (_des == null)
                _des = new DesAlgorithm();

            if (_lastKey == null || !KeysEqual(_lastKey, roundKey))
            {
                _des.SetKey(roundKey);
                _lastKey = (byte[])roundKey.Clone();
            }
            return _des.Encrypt(inputBlock);
        }

        private static bool KeysEqual(byte[] a, byte[] b)
        {
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++)
                if (a[i] != b[i]) return false;
            return true;
        }
    }
}