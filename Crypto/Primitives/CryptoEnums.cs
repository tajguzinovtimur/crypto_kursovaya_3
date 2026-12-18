namespace CryptoCourseProject.Crypto.Primitives;

public enum CipherModeKind
{
    Ecb,
    Cbc,
    Pcbc,
    Cfb,
    Ofb,
    Ctr,
    RandomDelta
}

public enum PaddingKind
{
    Zeros,
    AnsiX923,
    Pkcs7,
    Iso10126
}
