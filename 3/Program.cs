using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Crypt.Lab3.FiniteField;
using Crypt.Lab3.Rijndael;
using CipherMode = Crypt.Enums.CipherMode;
using PaddingMode = Crypt.Enums.PaddingMode;

internal static class Program
{
    public static async Task Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine("Лабораторная работа №3 - GF(2^8) и Rijndael\n");

        while (true)
        {
            Console.WriteLine("1. Арифметика GF(2^8) и двоичные полиномы");
            Console.WriteLine("2. Зашифровать файл");
            Console.WriteLine("3. Расшифровать файл");
            Console.WriteLine("4. Проверить шифрование случайной последовательности байтов");
            Console.WriteLine("0. Выход");
            Console.Write("Выбор: ");

            string choice = (Console.ReadLine() ?? "").Trim();
            Console.WriteLine();

            try
            {
                switch (choice)
                {
                    case "1": RunFieldMenu(); break;
                    case "2": await EncryptFileAsync(); break;
                    case "3": await DecryptFileAsync(); break;
                    case "4": await DemonstrateRandomBytesAsync(); break;
                    case "0": return;
                    default: Console.WriteLine("Неизвестный пункт меню.\n"); break;
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ошибка: {ex.Message}\n");
            }
        }
    }

    private static void RunFieldMenu()
    {
        Console.WriteLine("1. Сложение двух элементов");
        Console.WriteLine("2. Умножение двух элементов по модулю");
        Console.WriteLine("3. Обратный элемент по модулю");
        Console.WriteLine("4. Проверка полинома на неприводимость");
        Console.WriteLine("5. Все неприводимые полиномы степени 8");
        Console.WriteLine("6. Разложение полинома на неприводимые множители");
        int operation = ReadChoice("Операция: ", 1, 2, 3, 4, 5, 6);

        switch (operation)
        {
            case 1:
            {
                Gf256 field = ReadField();
                byte a = ReadByteHex("Первый элемент (HEX): ");
                byte b = ReadByteHex("Второй элемент (HEX): ");
                Console.WriteLine($"Результат: 0x{field.Add(a, b):X2}\n");
                break;
            }
            case 2:
            {
                Gf256 field = ReadField();
                byte a = ReadByteHex("Первый элемент (HEX): ");
                byte b = ReadByteHex("Второй элемент (HEX): ");
                Console.WriteLine($"Результат: 0x{field.Multiply(a, b):X2}\n");
                break;
            }
            case 3:
            {
                Gf256 field = ReadField();
                byte value = ReadByteHex("Элемент (HEX): ");
                Console.WriteLine($"Обратный элемент: 0x{field.Inverse(value):X2}\n");
                break;
            }
            case 4:
            {
                BigInteger polynomial = ReadPolynomial("Полином (HEX): ");
                Console.WriteLine(BinaryPolynomial.IsIrreducible(polynomial)
                    ? "Полином неприводим.\n"
                    : "Полином приводим.\n");
                break;
            }
            case 5:
            {
                IReadOnlyList<ushort> polynomials = BinaryPolynomial.GetAllIrreducibleDegree8();
                Console.WriteLine($"Найдено полиномов: {polynomials.Count}");
                Console.WriteLine(string.Join(" ", polynomials.Select(x => $"0x{x:X3}")) + "\n");
                break;
            }
            case 6:
            {
                BigInteger polynomial = ReadPolynomial("Полином (HEX): ");
                IReadOnlyList<BigInteger> factors = BinaryPolynomial.Factor(polynomial);
                Console.WriteLine("Разложение: " + string.Join(" * ", factors.Select(BinaryPolynomial.ToHex)) + "\n");
                break;
            }
        }
    }

    private static async Task EncryptFileAsync()
    {
        Console.Write("Путь к исходному файлу: ");
        string inputPath = ReadExistingPath();
        Console.Write("Путь для результата (Enter - добавить .enc): ");
        string outputPath = Console.ReadLine()?.Trim().Trim('"') ?? "";
        if (string.IsNullOrWhiteSpace(outputPath))
            outputPath = inputPath + ".enc";

        int blockBits = ReadChoice("Размер блока (128/192/256): ", 128, 192, 256);
        int keyBits = ReadChoice("Размер ключа (128/192/256): ", 128, 192, 256);
        ushort modulus = ReadModulus();
        CipherMode mode = ReadMode();
        PaddingMode padding = ReadPadding();

        byte[] key = ReadKey(keyBits / 8, allowGenerate: true);
        byte[]? iv = mode == CipherMode.ECB
            ? null
            : ReadHexOrGenerate("IV в HEX (Enter - сгенерировать): ", blockBits / 8);

        var algorithm = new RijndaelAlgorithm(blockBits, modulus);
        var context = new Crypt.Context.SymmetricAlgorithmContext(
            algorithm, key, mode, padding, iv, 1);
        await context.EncryptFileAsync(inputPath, outputPath);

        Console.WriteLine("Файл успешно зашифрован.");
        Console.WriteLine($"Результат: {Path.GetFullPath(outputPath)}");
        Console.WriteLine($"Ключ (сохраните): {Convert.ToHexString(key)}");
        Console.WriteLine($"IV: {(iv is null ? "не используется" : Convert.ToHexString(iv))}");
        Console.WriteLine($"Параметры: блок {blockBits}, ключ {keyBits}, модуль 0x{modulus:X3}, {mode}, {padding}");
        Console.WriteLine("Для расшифрования повторно укажите эти параметры, ключ и IV.\n");
    }

    private static async Task DecryptFileAsync()
    {
        Console.Write("Путь к зашифрованному файлу: ");
        string inputPath = ReadExistingPath();
        Console.Write("Путь для восстановленного файла (Enter - добавить .dec): ");
        string outputPath = Console.ReadLine()?.Trim().Trim('"') ?? "";
        if (string.IsNullOrWhiteSpace(outputPath))
            outputPath = inputPath + ".dec";

        int blockBits = ReadChoice("Размер блока (128/192/256): ", 128, 192, 256);
        int keyBits = ReadChoice("Размер ключа (128/192/256): ", 128, 192, 256);
        ushort modulus = ReadModulus();
        CipherMode mode = ReadMode();
        PaddingMode padding = ReadPadding();

        byte[] key = ReadKey(keyBits / 8, allowGenerate: false);
        byte[]? iv = mode == CipherMode.ECB
            ? null
            : ReadHexOrGenerate("IV из шага шифрования (HEX): ", blockBits / 8, allowGenerate: false);

        var algorithm = new RijndaelAlgorithm(blockBits, modulus);
        var context = new Crypt.Context.SymmetricAlgorithmContext(
            algorithm, key, mode, padding, iv, 1);
        await context.DecryptFileAsync(inputPath, outputPath);

        Console.WriteLine($"Файл успешно расшифрован: {Path.GetFullPath(outputPath)}\n");
    }

    private static async Task DemonstrateRandomBytesAsync()
    {
        byte[] source = new byte[128];
        RandomNumberGenerator.Fill(source);

        byte[] key = new byte[16];
        byte[] iv = new byte[16];
        RandomNumberGenerator.Fill(key);
        RandomNumberGenerator.Fill(iv);

        var algorithm = new RijndaelAlgorithm(128, 0x11B);
        var context = new Crypt.Context.SymmetricAlgorithmContext(
            algorithm, key, CipherMode.CBC, PaddingMode.PKCS7, iv);

        byte[] encrypted = await context.EncryptAsync(source);
        byte[] decrypted = await context.DecryptAsync(encrypted);

        Console.WriteLine($"Исходная последовательность: {source.Length} байт");
        Console.WriteLine($"После шифрования: {encrypted.Length} байт");
        Console.WriteLine($"Совпадение после расшифрования: {source.SequenceEqual(decrypted)}\n");
    }

    private static Gf256 ReadField()
    {
        ushort modulus = ReadModulus();
        var field = new Gf256(modulus);
        if (!field.IsIrreducible)
            throw new ReducibleModulusException(modulus);
        return field;
    }

    private static ushort ReadModulus()
    {
        BigInteger value = ReadPolynomial("Неприводимый модуль степени 8 (HEX, например 11B): ");
        if (value < 0x100 || value > 0x1FF)
            throw new ArgumentException("Модуль должен быть полиномом степени 8 (0x100..0x1FF).");
        var field = new Gf256((ushort)value);
        if (!field.IsIrreducible)
            throw new ReducibleModulusException((ushort)value);
        return (ushort)value;
    }

    private static CipherMode ReadMode()
    {
        Console.WriteLine("Режимы: 0 ECB, 1 CBC, 2 PCBC, 3 CFB, 4 OFB, 5 CTR, 6 Random Delta");
        return (CipherMode)ReadChoice("Режим: ", 0, 1, 2, 3, 4, 5, 6);
    }

    private static PaddingMode ReadPadding()
    {
        Console.WriteLine("Набивка: 0 Zeros, 1 ANSI X.923, 2 PKCS7, 3 ISO 10126");
        return (PaddingMode)ReadChoice("Набивка: ", 0, 1, 2, 3);
    }

    private static byte[] ReadKey(int length, bool allowGenerate)
    {
        Console.Write(allowGenerate
            ? "Ключ в HEX (Enter - сгенерировать случайный): "
            : "Введите ключ из шага шифрования (HEX): ");
        string value = (Console.ReadLine() ?? "").Trim().Replace("0x", "", StringComparison.OrdinalIgnoreCase);

        if (value.Length == 0 && allowGenerate)
        {
            byte[] generated = new byte[length];
            RandomNumberGenerator.Fill(generated);
            return generated;
        }

        byte[] key = Convert.FromHexString(value);
        if (key.Length != length)
            throw new ArgumentException($"Для выбранного размера требуется ключ длиной {length} байт.");
        return key;
    }

    private static byte[] ReadHexOrGenerate(string prompt, int length, bool allowGenerate = true)
    {
        Console.Write(prompt);
        string value = (Console.ReadLine() ?? "").Trim().Replace("0x", "", StringComparison.OrdinalIgnoreCase);
        if (value.Length == 0 && allowGenerate)
        {
            byte[] generated = new byte[length];
            RandomNumberGenerator.Fill(generated);
            return generated;
        }

        byte[] bytes = Convert.FromHexString(value);
        if (bytes.Length != length)
            throw new ArgumentException($"Требуется {length} байт.");
        return bytes;
    }

    private static byte ReadByteHex(string prompt)
    {
        BigInteger value = ReadPolynomial(prompt);
        if (value < 0 || value > 0xFF)
            throw new ArgumentOutOfRangeException(nameof(value), "Элемент должен занимать один байт (00..FF).");
        return (byte)value;
    }

    private static BigInteger ReadPolynomial(string prompt)
    {
        Console.Write(prompt);
        return BinaryPolynomial.ParseHex(Console.ReadLine() ?? "");
    }

    private static int ReadChoice(string prompt, params int[] values)
    {
        Console.Write(prompt);
        if (!int.TryParse(Console.ReadLine(), out int result) || !values.Contains(result))
            throw new ArgumentException("Выбрано недопустимое значение.");
        return result;
    }

    private static string ReadExistingPath()
    {
        string path = (Console.ReadLine() ?? "").Trim().Trim('"');
        if (!File.Exists(path))
            throw new FileNotFoundException("Файл не найден.", path);
        return Path.GetFullPath(path);
    }
}
