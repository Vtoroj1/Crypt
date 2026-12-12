using System.Numerics;

namespace CryptoLab4;

internal static class Program
{
    private const int MaxN = 100_000;

    private static void Main()
    {
        int[] spf = NumberTheory.BuildSmallestPrimeFactorTable(MaxN);

        while (true)
        {
            Console.WriteLine();
            Console.WriteLine("1. Найти все первообразные корни из 1 в Z_n");
            Console.WriteLine("2. Перебрать все n от 2 до 100000 (сводная статистика)");
            Console.WriteLine("3. Продемонстрировать протокол Диффи-Хеллмана");
            Console.WriteLine("0. Выход");
            Console.Write("Выберите пункт: ");

            string? choice = Console.ReadLine()?.Trim();
            switch (choice)
            {
                case "1":
                    FindRootsMenu(spf);
                    break;
                case "2":
                    ScanRangeMenu(spf);
                    break;
                case "3":
                    DiffieHellmanMenu();
                    break;
                case "0":
                    return;
                default:
                    Console.WriteLine("Неизвестный пункт меню.");
                    break;
            }
        }
    }

    private static void FindRootsMenu(int[] spf)
    {
        Console.Write($"Введите n (2..{MaxN}): ");
        if (!int.TryParse(Console.ReadLine(), out int n) || n < 2 || n > MaxN)
        {
            Console.WriteLine("Ошибка: n должно быть целым числом от 2 до 100000.");
            return;
        }

        int phi = NumberTheory.EulerPhi(n, spf);
        Console.WriteLine($"φ({n}) = {phi}");

        if (!PrimitiveRoots.HasPrimitiveRoot(n, spf))
        {
            Console.WriteLine("Первообразных корней из 1 не существует.");
            Console.WriteLine("n не имеет вида 2, 4, p^k или 2*p^k для нечётного простого p.");
            return;
        }

        List<int> roots = PrimitiveRoots.FindAll(n, spf);
        Console.WriteLine($"Количество найденных корней: {roots.Count}");
        Console.WriteLine($"По теореме φ(φ(n)) = {NumberTheory.EulerPhi(phi, spf)}");
        Console.WriteLine("Все первообразные корни:");
        Console.WriteLine(string.Join(", ", roots));
    }

    private static void ScanRangeMenu(int[] spf)
    {
        Console.WriteLine($"Выполняется проверка всех n от 2 до {MaxN}...");
        var result = PrimitiveRoots.ScanRange(MaxN, spf);
        Console.WriteLine("Перебор завершён.");
        Console.WriteLine($"Количество n, для которых корни существуют: {result.NumbersWithRoots}");
        Console.WriteLine($"Суммарное количество корней по всем таким n: {result.TotalRoots:N0}");
    }

    private static void DiffieHellmanMenu()
    {
        Console.WriteLine();
        Console.WriteLine("Протокол Диффи-Хеллмана");
        Console.WriteLine("Открытые параметры:");
        Console.WriteLine($"p - простое число, длина: {DhParameters.P.GetBitLength()} бит");
        Console.WriteLine($"g = {DhParameters.G}");
        Console.WriteLine("Алиса и Боб создают секретные показатели и открытые значения.");

        var alice = new DiffieHellmanParticipant("Алиса");
        var bob = new DiffieHellmanParticipant("Боб");
        alice.GenerateKeys();
        bob.GenerateKeys();

        Console.WriteLine();
        Console.WriteLine("1. Генерация открытых значений:");
        Console.WriteLine($"A = g^a mod p = {Preview(alice.PublicKey)}");
        Console.WriteLine($"B = g^b mod p = {Preview(bob.PublicKey)}");
        Console.WriteLine("Секретные показатели a и b не выводятся и не передаются.");

        Console.WriteLine();
        Console.WriteLine("2. Имитируем обмен открытыми значениями A и B.");
        BigInteger aliceSecret = alice.ComputeSharedSecret(bob.PublicKey);
        BigInteger bobSecret = bob.ComputeSharedSecret(alice.PublicKey);

        Console.WriteLine();
        Console.WriteLine("3. Независимое вычисление общего секрета:");
        Console.WriteLine($"K Алисы = {Preview(aliceSecret)}");
        Console.WriteLine($"K Боба = {Preview(bobSecret)}");
        Console.WriteLine($"Секреты совпадают: {aliceSecret == bobSecret}");
    }

    private static string Preview(BigInteger value)
    {
        string hex = NumberTheory.ToHex(value);
        if (hex.Length <= 72)
            return "0x" + hex;
        return "0x" + hex[..32] + "..." + hex[^32..];
    }
}
