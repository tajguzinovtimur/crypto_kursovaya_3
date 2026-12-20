using CryptoCourseProject.Crypto.BlockCiphers;
using CryptoCourseProject.Crypto.FileProcessing;
using CryptoCourseProject.Crypto.Primitives;

namespace CryptoCourseProject.Tests;

public static class FileCipherSelfTest
{
    public static async Task RunAsync()
    {
        var directory = Path.Combine(Path.GetTempPath(), "CryptoCourseProjectSelfTest", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var inputPath = Path.Combine(directory, "input.bin");
            var encryptedPath = Path.Combine(directory, "encrypted.bin");
            var outputPath = Path.Combine(directory, "output.bin");
            var source = Enumerable.Range(0, 10003).Select(value => (byte)(value * 31)).ToArray();
            await File.WriteAllBytesAsync(inputPath, source);

            var cipher = new DesCipher(Convert.FromHexString("133457799BBCDFF1"));
            var service = new FileCipherService(cipher);
            var options = new FileCipherOptions(
                CipherModeKind.Cbc,
                PaddingKind.Pkcs7,
                Convert.FromHexString("0102030405060708"));

            await service.EncryptAsync(inputPath, encryptedPath, options);
            await service.DecryptAsync(encryptedPath, outputPath, options);
            var restored = await File.ReadAllBytesAsync(outputPath);
            if (!restored.SequenceEqual(source))
                throw new InvalidOperationException("Файловое шифрование: данные не восстановились.");
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
    }
}
