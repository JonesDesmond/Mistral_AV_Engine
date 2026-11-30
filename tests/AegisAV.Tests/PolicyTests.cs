using AegisAV.Engine.Maintenance;
using AegisAV.Engine.Scanning;
using AegisAV.Shared;
using AegisAV.Shared.State;
using Xunit;

namespace AegisAV.Tests;

public class PolicyTests
{
    [Theory]
    [InlineData(@"C:\Games", @"c:\games\steam\game.exe", true)]
    [InlineData(@"C:\Games", @"C:\GAMES", true)]
    [InlineData(@"C:\Games", @"C:\GamesBackup\x.exe", false)]
    [InlineData(@"c:\games\", @"C:\Games\x.exe", true)]
    [InlineData("*.iso", @"D:\Downloads\Ubuntu.ISO", true)]
    [InlineData("*.iso", @"D:\Downloads\iso-notes.txt", false)]
    [InlineData("SteamApps", @"D:\Steam\steamapps\common\x.dll", true)]
    public void UserExclusions_AreCaseInsensitive_AndPrecise(string exclusion, string path, bool excluded)
    {
        var policy = new ScanPolicy(new[] { exclusion });
        Assert.Equal(excluded, policy.IsExcluded(path));
    }

    [Theory]
    [InlineData(@"C:\pagefile.sys")]
    [InlineData(@"C:\$Recycle.Bin\S-1-5\x.exe")]
    [InlineData(@"C:\System Volume Information\tracking.log")]
    public void BuiltInExclusions_Apply(string path) => Assert.True(new ScanPolicy().IsExcluded(path));

    [Fact]
    public void NormalFiles_AreNotExcluded() => Assert.False(new ScanPolicy().IsExcluded(@"C:\Users\me\Downloads\setup.exe"));

    [Fact]
    public void Settings_FromV1_AreMigratedToSafeDefaults()
    {
        var dir = Path.Combine(Path.GetTempPath(), "aegis-set-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "settings.json");
            File.WriteAllText(path, """{ "AutoQuarantine": true, "EnableHeuristics": true, "HeuristicRiskThreshold": 8, "MaxFileSizeMB": 256, "Exclusions": ["C:\\X", " ", "c:\\x"] }""");
            var s = AppSettings.Load(path);
            Assert.False(s.AutoQuarantine);
            Assert.False(s.EnableHeuristics);
            Assert.Equal(AppSettings.CurrentVersion, s.SettingsVersion);
            Assert.Single(s.Exclusions);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Defaults_AreSafe()
    {
        var s = new AppSettings();
        Assert.False(s.AutoQuarantine);
        Assert.False(s.EnableHeuristics);
        Assert.True(s.RealTimeProtection);
        Assert.True(s.AutoUpdate);
        Assert.True(s.UsesOfficialMirror);
    }

    [Fact]
    public void Update_IsDue_OnlyAfterInterval_AndBacksOffAfterFailure()
    {
        var s = new AppSettings { AutoUpdate = true, UpdateIntervalHours = 6 };
        var now = new DateTime(2026, 11, 30, 12, 0, 0, DateTimeKind.Utc);

        Assert.True(MaintenanceScheduler.IsUpdateDue(s, new AppState(), now));
        Assert.False(MaintenanceScheduler.IsUpdateDue(s, new AppState { LastUpdateSuccessUtc = now.AddHours(-1), LastUpdateAttemptUtc = now.AddHours(-1) }, now));
        Assert.True(MaintenanceScheduler.IsUpdateDue(s, new AppState { LastUpdateSuccessUtc = now.AddHours(-7), LastUpdateAttemptUtc = now.AddHours(-7) }, now));
        // failed 10 minutes ago: wait
        Assert.False(MaintenanceScheduler.IsUpdateDue(s, new AppState { LastUpdateSuccessUtc = now.AddHours(-7), LastUpdateAttemptUtc = now.AddMinutes(-10) }, now));
        Assert.False(MaintenanceScheduler.IsUpdateDue(new AppSettings { AutoUpdate = false }, new AppState(), now));
    }

    [Fact]
    public void ScheduledScan_RunsOncePerSlot_AndCatchesUpMissedSlots()
    {
        var s = new AppSettings { ScheduledScanEnabled = true, ScheduledScanDay = DayOfWeek.Sunday, ScheduledScanHour = 12 };
        var sunday1300 = new DateTime(2026, 11, 29, 13, 0, 0, DateTimeKind.Local); // a Sunday
        Assert.Equal(DayOfWeek.Sunday, sunday1300.DayOfWeek);

        Assert.True(MaintenanceScheduler.IsScheduledScanDue(s, new AppState(), sunday1300));
        var ranAt1201 = new AppState { LastScheduledScanUtc = sunday1300.AddMinutes(-59).ToUniversalTime() };
        Assert.False(MaintenanceScheduler.IsScheduledScanDue(s, ranAt1201, sunday1300));
        // PC was off on Sunday; Tuesday it should catch up
        var ranLastWeek = new AppState { LastScheduledScanUtc = sunday1300.AddDays(-7).ToUniversalTime() };
        Assert.True(MaintenanceScheduler.IsScheduledScanDue(s, ranLastWeek, sunday1300.AddDays(2)));
        Assert.False(MaintenanceScheduler.IsScheduledScanDue(new AppSettings(), new AppState(), sunday1300));
    }
}
