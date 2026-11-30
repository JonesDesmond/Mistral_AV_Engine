using System.Security.AccessControl;
using System.Security.Principal;
using AegisAV.Shared;

namespace AegisAV.Engine.Maintenance;

/// <summary>
/// The service runs as SYSTEM but the app runs as the signed-in user. Both must be able to
/// write the shared data folder, so the service grants the Users group modify rights on it
/// (inherited by everything inside). The installer does the same.
/// </summary>
public static class DataFolderAccess
{
    public static void GrantUsersModify(string dir)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            Directory.CreateDirectory(dir);
            var info = new DirectoryInfo(dir);
            var security = info.GetAccessControl();
            var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Modify | FileSystemRights.Synchronize,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            info.SetAccessControl(security);
        }
        catch (Exception ex)
        {
            DebugLog.Write("Service", "could not grant Users access to data folder: " + ex.Message);
        }
    }
}
