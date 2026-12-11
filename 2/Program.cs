using System;
using System.Collections.Generic;
using System.Numerics;

class Program
{
    static void Main()
    {
        var rng = new Random(42);
        DemoP1();
        DemoP2(rng);
        DemoP3(rng);
        DemoP4(rng);
    }

    static void DemoP1()
    {
        Console.WriteLine("1. Legendre");
        foreach (var p in new BigInteger[] { 3, 5, 7, 11 })
        {
            Console.Write($"p={p}: ");
            for (BigInteger a = 0; a < p; a++)
                Console.Write($"{CryptoMath.Legendre(a, p)} ");
            Console.WriteLine();
        }

        Console.WriteLine("\n1. Jacobi");
        foreach (var n in new BigInteger[] { 15, 21, 45 })
        {
            Console.Write($"n={n}: ");
            for (BigInteger a = 1; a < n; a++)
                Console.Write($"{CryptoMath.Jacobi(a, n)} ");
            Console.WriteLine();
        }
        Console.WriteLine($"Jacobi(5,13)={CryptoMath.Jacobi(5, 13)}  Legendre(5,13)={CryptoMath.Legendre(5, 13)}");

        Console.WriteLine("\n1. GCD");
        foreach (var (a, b) in new[] {
            (new BigInteger(1071), new BigInteger(462)),
            (new BigInteger(240),  new BigInteger(46)),
            (new BigInteger(0),    new BigInteger(5)),
            (new BigInteger(-24),  new BigInteger(18)) })
        {
            var g1 = CryptoMath.GcdEuclid(a, b);
            var g2 = CryptoMath.GcdBinary(a, b);
            Console.WriteLine($"gcd({a},{b}) = Euclid:{g1}  Binary:{g2}  match:{g1 == g2}");
        }

        Console.WriteLine("\n1. Extended GCD (Bezout)");
        foreach (var (a, b) in new[] {
            (new BigInteger(1071), new BigInteger(462)),
            (new BigInteger(240),  new BigInteger(46)),
            (new BigInteger(-24),  new BigInteger(18)) })
        {
            var (g, x, y) = CryptoMath.GcdExtended(a, b);
            Console.WriteLine($"egcd({a},{b}) -> g={g}, x={x}, y={y}, a·x+b·y={a * x + b * y}, ok={a * x + b * y == g}");
        }

        Console.WriteLine("\n1. ModPow");
        Console.WriteLine($"2^10 mod 1000 = {CryptoMath.ModPow(2, 10, 1000)}");
        Console.WriteLine($"3^100 mod 7 = {CryptoMath.ModPow(3, 100, 7)}");
        Console.WriteLine($"(-2)^3 mod 7 = {CryptoMath.ModPow(-2, 3, 7)}");

        Console.WriteLine("\n1. phi (3 methods)");
        Console.WriteLine(" n  def fact dft equal");
        for (int n = 1; n <= 20; n++)
        {
            var a = CryptoMath.PhiByDefinition(n);
            var b = CryptoMath.PhiByFactorization(n);
            var c = CryptoMath.PhiByDft(n);
            Console.WriteLine($"{n,2}  {a,3}  {b,4}  {c,3}  {a == b && b == c}");
        }

        Console.WriteLine("\n1. Carmichael");
        Console.WriteLine(" n lambda phi lam|phi lam==phi");
        for (int n = 1; n <= 20; n++)
        {
            var lam = CryptoMath.Carmichael(n);
            var phi = CryptoMath.PhiByFactorization(n);
            Console.WriteLine($"{n,2} {lam,6} {phi,3} {phi % lam == 0,-6} {lam == phi}");
        }
    }

    static void DemoP2(Random rng)
    {
        Console.WriteLine("\n2. Primality tests (p=0.99)");
        Console.WriteLine("  n  actual  Fermat  Solovay  Miller-Rabin");
        BigInteger[] ns = { 5, 7, 9, 11, 15, 17, 19, 21, 25, 27, 29, 31, 33, 35, 37 };
        foreach (var n in ns)
        {
            bool actual = IsPrime(n);
            bool f = PrimalityTestFactory.Create(PrimalityTestType.Fermat, rng).IsProbablePrime(n, 0.99);
            bool s = PrimalityTestFactory.Create(PrimalityTestType.SolovayStrassen, rng).IsProbablePrime(n, 0.99);
            bool m = PrimalityTestFactory.Create(PrimalityTestType.MillerRabin, rng).IsProbablePrime(n, 0.99);
            Console.WriteLine($"{n,3}  {actual,-6}  {f,-6}  {s,-7}  {m}");
        }

        Console.WriteLine("\n2. Carmichael (100 trials)");
        Console.WriteLine("  n  Fermat(true)  Solovay(true)  MR(true)");
        foreach (var n in new BigInteger[] { 561, 1105, 1729, 2465 })
        {
            int f = 0, s = 0, m = 0;
            for (int i = 0; i < 100; i++)
            {
                if (PrimalityTestFactory.Create(PrimalityTestType.Fermat, rng).IsProbablePrime(n, 0.99)) f++;
                if (PrimalityTestFactory.Create(PrimalityTestType.SolovayStrassen, rng).IsProbablePrime(n, 0.99)) s++;
                if (PrimalityTestFactory.Create(PrimalityTestType.MillerRabin, rng).IsProbablePrime(n, 0.99)) m++;
            }
            Console.WriteLine($"{n,4}  {f,12}  {s,13}  {m,7}");
        }
    }

    static void DemoP3(Random rng)
    {
        Console.WriteLine("\n3. RSA key generation");
        var rsa = new RsaCipherService(
            RsaCipherService.PrimalityTest.MillerRabin, 0.999, 256, rng);

        var kp = rsa.KeyGen.Generate();
        Console.WriteLine($"p = {kp.P}");
        Console.WriteLine($"q = {kp.Q}");
        Console.WriteLine($"n = {kp.Public.N}  ({kp.Public.N.GetBitLength()} bits)");
        Console.WriteLine($"e = {kp.Public.E}");
        Console.WriteLine($"d = {kp.Private.D}");
        Console.WriteLine($"e·d ≡ 1 (mod φ) : {(kp.Public.E * kp.Private.D) % kp.Phi == 1}");
        Console.WriteLine($"λ | φ : {kp.Phi % kp.Lambda == 0}");

        var kp2 = rsa.KeyGen.Generate();
        Console.WriteLine($"new keypair different: {kp.Public.N != kp2.Public.N}");

        Console.WriteLine("\n3. RSA encrypt / decrypt");
        BigInteger m = BigInteger.Parse("12345678901234567890");
        var c = rsa.Encrypt(m, kp.Public);
        var back = rsa.Decrypt(c, kp.Private);
        Console.WriteLine($"m = {m}");
        Console.WriteLine($"c = {c}");
        Console.WriteLine($"decrypt = {back}");
        Console.WriteLine($"ok = {m == back}");

        Console.WriteLine("\n3. byte[] roundtrip");
        string msg = "Hello, RSA!";
        byte[] plain = System.Text.Encoding.UTF8.GetBytes(msg);
        byte[] cipher = rsa.Encrypt(plain, kp.Public);
        byte[] round = rsa.Decrypt(cipher, kp.Private);
        Console.WriteLine($"plain={msg}  restored={System.Text.Encoding.UTF8.GetString(round)}");
    }

    static void DemoP4(Random rng)
    {
        Console.WriteLine("\n4. Wiener vulnerable key");
        var gen = new WienerVulnerableKeyGenerator(
            RsaCipherService.PrimalityTest.MillerRabin, 0.999, 256, 64, rng);
        var kp = gen.Generate();
        var nFourth = CryptoMath.ISqrt(CryptoMath.ISqrt(kp.N));
        Console.WriteLine($"n = {kp.N}");
        Console.WriteLine($"e = {kp.E}");
        Console.WriteLine($"d (real)= {kp.D}  ({kp.D.GetBitLength()} bits)");
        Console.WriteLine($"d < n^(1/4)/3 : {kp.D < nFourth / 3}");

        Console.WriteLine("\n4. Wiener attack");
        var result = WienerAttack.Attack(kp.N, kp.E);
        Console.WriteLine($"success : {result.Success}");
        Console.WriteLine($"d (found) : {result.FoundD}");
        Console.WriteLine($"phi(found) : {result.FoundPhi}");
        Console.WriteLine($"p (found) : {result.P}");
        Console.WriteLine($"q (found) : {result.Q}");
        Console.WriteLine($"d match : {result.FoundD == kp.D}");
        Console.WriteLine($"phi match : {result.FoundPhi == kp.Phi}");
        Console.WriteLine($"p·q == n : {result.P * result.Q == kp.N}");

        Console.WriteLine("\n4. Convergents of e/n");
        Console.WriteLine("  i  k  d  phi_candidate  valid");
        foreach (var cv in result.Convergents)
        {
            string phi = cv.PhiCandidate.HasValue ? Short(cv.PhiCandidate.Value.ToString(), 20) : "—";
            Console.WriteLine($"{cv.Index,3}  {Short(cv.K.ToString(), 6)}  {Short(cv.D.ToString(), 6)}  {phi,-20}  {cv.IsValid}");
        }

        Console.WriteLine("\n4. Attack on normal key");
        var rsa = new RsaCipherService(
            RsaCipherService.PrimalityTest.MillerRabin, 0.999, 256, rng);
        var normal = rsa.KeyGen.Generate();
        var nf = CryptoMath.ISqrt(CryptoMath.ISqrt(normal.Public.N));
        var normalResult = WienerAttack.Attack(normal.Public.N, normal.Public.E);
        Console.WriteLine($"d normal : {Short(normal.Private.D.ToString(), 40)}  ({normal.Private.D.GetBitLength()} bits)");
        Console.WriteLine($"d > n^(1/4)/3 : {normal.Private.D > nf / 3}");
        Console.WriteLine($"attack success: {normalResult.Success}");
    }

    static bool IsPrime(BigInteger n)
    {
        if (n < 2) return false;
        for (BigInteger d = 2; d * d <= n; d++) if (n % d == 0) return false;
        return true;
    }
    static string Short(string s, int max) => s.Length <= max ? s : s.Substring(0, max - 3) + "...";
}