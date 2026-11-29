namespace AegisAV.Engine.Signatures;

/// <summary>
/// Well-known EICAR test-file hashes, always loaded so the product can be
/// verified end-to-end before any ClamAV database has been downloaded.
/// The EICAR string is a harmless industry-standard test file.
/// </summary>
public static class BuiltinSignatures
{
    public const string EicarString = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    public static IEnumerable<(string Algorithm, string Hex, string Name)> Get() => new[]
    {
        ("MD5", "44D88612FEA8A8F36DE82E1278ABB02F", "Eicar.Test-File"),
        ("SHA1", "3395856CE81F2B7382DEE72602F798B642F14140", "Eicar.Test-File"),
        ("SHA256", "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F", "Eicar.Test-File"),
    };

    public static void AddTo(SignatureDatabase db)
    {
        foreach (var (algo, hex, name) in Get())
            db.AddHash(algo, hex, name);
    }
}
