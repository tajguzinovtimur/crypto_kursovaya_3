namespace CryptoCourseProject.Crypto.FileProcessing;

public interface IFileCipherService
{
    Task EncryptAsync(
        string inputPath,
        string outputPath,
        FileCipherOptions options,
        CancellationToken cancellationToken = default);

    Task DecryptAsync(
        string inputPath,
        string outputPath,
        FileCipherOptions options,
        CancellationToken cancellationToken = default);
}
