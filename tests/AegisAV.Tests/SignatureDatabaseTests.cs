using AegisAV.Engine.Signatures;
using Xunit;

namespace AegisAV.Tests;

public class SignatureDatabaseTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "aegis-tests-" + Guid.NewGuid().ToString("N"));

    public SignatureDatabaseTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public void LoadsHashAndPatternFiles()
    {
        File.WriteAllText(Path.Combine(_dir, "test.hdb"),
            "44d88612fea8a8f36de82e1278abb02f:68:Eicar.Test-File\n");
        File.WriteAllText(Path.Combine(_dir, "test.ndb"),
            "Test.HexSig:0:*:6a7a??{1-3}42\n");

        var db = new SignatureDatabase();
        db.LoadDirectory(_dir);

        Assert.Equal(2, db.SignatureCount);
        Assert.Equal("Eicar.Test-File", db.MatchHash("MD5", "44D88612FEA8A8F36DE82E1278ABB02F"));
        Assert.Null(db.MatchHash("MD5", "00000000000000000000000000000000"));

        byte[] buffer = { 0x00, 0x6a, 0x7a, 0x11, 0x99, 0x42, 0x00 };
        var matches = db.MatchPatterns(buffer).ToList();
        Assert.Single(matches);
        Assert.Equal("Test.HexSig", matches[0].Name);
    }

    [Fact]
    public void BuiltinEicarSignatures_ArePresent()
    {
        var db = new SignatureDatabase();
        BuiltinSignatures.AddTo(db);
        Assert.Equal("Eicar.Test-File", db.MatchHash("SHA256", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"));
        Assert.Equal(3, db.SignatureCount);
    }
}
