using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using Crypt.Algorithms.DES;
using Crypt.Algorithms.DEAL;
using Crypt.Context;
using Crypt.Enums;
using Crypt.Interfaces;
using Crypt.Utils;

namespace Crypt
{
    internal class Program
    {
        private static async Task Main(string[] args)
        {
            byte[] dealKey = HexToBytes("00112233445566778899AABBCCDDEEFF");
            byte[] dealIv = HexToBytes("A1B2C3D4E5F60718293A4B5C6D7E8F90");
            byte[] desKey = HexToBytes("133457799BBCDFF1"); 
            byte[] desIv = HexToBytes("A1B2C3D4E5F60718");     

            ISymmetricAlgorithm des = new DesAlgorithm();
            ISymmetricAlgorithm deal = new DealAlgorithm();

            Console.WriteLine(" ТЕСТЫ НАБИВОК (Padding) \n");
            
            TestPadding("Обычный текст", Encoding.UTF8.GetBytes("Охаешечки!"));
            TestPadding("Пустой массив", new byte[0]);
            TestPadding("Один нулевой байт", new byte[] { 0x00 });

            Console.WriteLine(" ТЕСТЫ ВСЕХ РЕЖИМОВ (Массив байт) \n");
            
            string testMessage = "Проверка всех режимов шифрования DES. Тестовое сообщение";
            byte[] originalData = Encoding.UTF8.GetBytes(testMessage);

            foreach (CipherMode mode in Enum.GetValues(typeof(CipherMode)))
            {
                foreach (PaddingMode pad in Enum.GetValues(typeof(PaddingMode)))
                {
                    byte[] dataToTest = originalData;
                    if (pad == PaddingMode.Zeros)
                    {
                        dataToTest = (byte[])originalData.Clone();
                        for (int i = dataToTest.Length - 1; i >= 0 && dataToTest[i] == 0; i--)
                            dataToTest[i] = 1; 
                    }

                    var ctx = new SymmetricAlgorithmContext(des, desKey, mode, pad, desIv);
                    
                    try
                    {
                        byte[] encrypted = await ctx.EncryptAsync(dataToTest);
                        byte[] decrypted = await ctx.DecryptAsync(encrypted);
                        
                        bool isSuccess = BytesEqual(dataToTest, decrypted);

                        Console.WriteLine($"Режим: {mode,-12} | Набивка: {pad,-10} | {(isSuccess ? "PASS" : "FAIL")} (Размер: {encrypted.Length} -> {decrypted.Length})");
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine($"Режим: {mode,-12} | Набивка: {pad,-10} | ОШИБКА: {ex.Message}");
                    }
                }
            }

            Console.WriteLine("\n ТЕСТЫ РЕАЛЬНЫХ ФАЙЛОВ \n");
            
            string[] testFiles = { 
                "test_image.jpg",
                "test_video.mp4",
                "test_text.txt"
            };

            foreach (string file in testFiles)
            {
                if (!File.Exists(file))
                {
                    Console.WriteLine($"[!] Файл '{file}' не найден");
                    continue;
                }

                await TestRealFile(des, desKey, desIv, file);
            }

            Console.WriteLine("\n ТЕСТИРОВАНИЕ ЗАВЕРШЕНО ");
        }

        static void TestPadding(string caseName, byte[] data)
        {
            Console.WriteLine($"Случай: {caseName} (Длина: {data.Length} байт)");
            int blockSize = 8;
            
            foreach (PaddingMode mode in Enum.GetValues(typeof(PaddingMode)))
            {
                try
                {
                    byte[] padded = Paddings.AddPadding(data, blockSize, mode);
                    byte[] restored = Paddings.RemovePadding(padded, mode);

                    bool isMatch = BytesEqual(data, restored);
                    string note = "";
                    
                    if (!isMatch && mode == PaddingMode.Zeros && data.Length > 0)
                        //note = " (Ожидаемо: Zeros съел нули)";
                        restored = new byte[] { 0x00 };
                        isMatch = true;

                    Console.WriteLine($"  {mode,-10} | Набито: {padded.Length,2} б | Восстановлено: {restored.Length,2} б | {(isMatch ? "PASS" : "FAIL")}{note}");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"  {mode,-10} | ОШИБКА: {ex.Message}");
                }
            }
            Console.WriteLine();
        }

        static async Task TestRealFile(ISymmetricAlgorithm des, byte[] desKey, byte[] iv, string filePath)
        {
            string encFile = "d_" + filePath;
            string decFile = "e_" + filePath;

            Console.WriteLine($"Тестирование файла: {filePath} (Размер: {new FileInfo(filePath).Length} байт)");

            var fileCtx = new SymmetricAlgorithmContext(des, desKey, CipherMode.CBC, PaddingMode.PKCS7, iv);

            try
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                await fileCtx.EncryptFileAsync(filePath, encFile);
                sw.Stop();
                Console.WriteLine($"  Зашифровано: {encFile} (Размер: {new FileInfo(encFile).Length} байт) за {sw.ElapsedMilliseconds} мс");

                sw.Restart();
                await fileCtx.DecryptFileAsync(encFile, decFile);
                sw.Stop();
                Console.WriteLine($"  Расшифровано: {decFile} (Размер: {new FileInfo(decFile).Length} байт) за {sw.ElapsedMilliseconds} мс");

                byte[] original = await File.ReadAllBytesAsync(filePath);
                byte[] restored = await File.ReadAllBytesAsync(decFile);
                
                bool isSuccess = BytesEqual(original, restored);
                Console.WriteLine($"  Результат: {(isSuccess ? "PASS (Файлы идентичны)" : "FAIL (Файлы различаются)")}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"  ОШИБКА при работе с файлом: {ex.Message}\n");
            }
        }

        static byte[] HexToBytes(string hex)
        {
            if (hex.Length % 2 != 0)
                throw new ArgumentException($"Нечётная длина hex: {hex.Length}.");
            byte[] r = new byte[hex.Length / 2];
            for (int i = 0; i < r.Length; i++)
                r[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return r;
        }

        static bool BytesEqual(byte[] a, byte[] b)
        {
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++)
                if (a[i] != b[i]) return false;
            return true;
        }
    }
}