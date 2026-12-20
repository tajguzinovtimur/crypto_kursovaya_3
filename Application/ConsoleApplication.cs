using CryptoCourseProject.Tests;

namespace CryptoCourseProject.Application;

public sealed class ConsoleApplication
{
    public async Task RunAsync(string[] args)
    {
        if (args.Contains("--help", StringComparer.OrdinalIgnoreCase) || args.Contains("-h", StringComparer.OrdinalIgnoreCase))
        {
            PrintHelp();
            return;
        }

        Console.WriteLine("Курсовой проект по основам криптографии, вариант В3");
        Console.WriteLine("Реализация криптографических алгоритмов и проверок.");
        Console.WriteLine();
        Console.WriteLine("Требуемые модули:");
        Console.WriteLine("  1. DES / TripleDES / DEAL");
        Console.WriteLine("  2. RSA / генерация ключей / атака Винера");
        Console.WriteLine("  3. Rijndael");
        Console.WriteLine("  4. Диффи—Хеллман");
        RsaSelfTest.Run();
        Console.WriteLine();
        Console.WriteLine("Проверка RSA и атаки Винера: OK");
        DiffieHellmanSelfTest.Run();
        Console.WriteLine("Проверка Диффи—Хеллмана: OK");
        DesSelfTest.Run();
        Console.WriteLine("Проверка DES: OK");
        TripleDesSelfTest.Run();
        Console.WriteLine("Проверка TripleDES: OK");
        DealSelfTest.Run();
        Console.WriteLine("Проверка DEAL: OK");
        RijndaelFieldSelfTest.Run();
        Console.WriteLine("Проверка поля Галуа Rijndael: OK");
        RijndaelCipherSelfTest.Run();
        Console.WriteLine("Проверка Rijndael 128/192/256: OK");
        ModesAndPaddingSelfTest.Run();
        Console.WriteLine("Проверка режимов и набивок: OK");
        await FileCipherSelfTest.RunAsync();
        Console.WriteLine("Проверка файлового шифрования: OK");
    }

    private static void PrintHelp()
    {
        Console.WriteLine("Курсовой проект по основам криптографии, вариант В3");
        Console.WriteLine();
        Console.WriteLine("Использование:");
        Console.WriteLine("  dotnet run                 запустить все самопроверки");
        Console.WriteLine("  dotnet run -- --self-test  запустить все самопроверки");
        Console.WriteLine("  dotnet run -- --help       показать эту справку");
        Console.WriteLine();
        Console.WriteLine("Реализованные модули: DES, TripleDES, DEAL, RSA, Rijndael, Диффи—Хеллман,");
        Console.WriteLine("режимы ECB/CBC/PCBC/CFB/OFB/CTR/Random Delta и файловое шифрование.");
    }
}
