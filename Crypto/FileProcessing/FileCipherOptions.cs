using CryptoCourseProject.Crypto.Primitives;

namespace CryptoCourseProject.Crypto.FileProcessing;

public sealed record FileCipherOptions(
    CipherModeKind Mode,
    PaddingKind Padding,
    byte[] InitializationVector,
    int MaxDegreeOfParallelism = 1);
