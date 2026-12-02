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

    /// <summary>
    /// Restricts a sensitive shared file (settings.json) to SYSTEM, Administrators and the
    /// creating account, with read-only for everyone else. Inheritance is blocked, so the
    /// Users-modify rule on the data folder no longer applies. Must be re-applied after every
    /// rewrite, because the atomic temp-file+rename gives the new file the folder's ACL.
    /// Only callable with enough rights (the service runs as SYSTEM; the portable app is the
    /// file's owner and gets FullControl through the current-user rule anyway).
    /// </summary>
    public static void ProtectSharedFile(string path)
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(path)) return;
        try
        {
            var fileInfo = new FileInfo(path);
            var security = new FileSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), FileSystemRights.Read, AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
        }
        catch (Exception ex)
        {
            DebugLog.Write("Service", "could not protect " + path + ": " + ex.Message);
        }
    }

    /// <summary>
    /// Restricts a sensitive shared directory to SYSTEM, Administrators and the creating
    /// account. With <paramref name="usersMayCreateFiles"/> other authenticated users may
    /// still create files (but not delete them: no DeleteChild), which keeps the app working
    /// for the primary user while stopping other local users from deleting vault items or
    /// planting files. Inheritance is blocked; files inside keep their own ACLs.
    /// </summary>
    public static void ProtectSharedDirectory(string dir, bool usersMayCreateFiles)
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            Directory.CreateDirectory(dir);
            var info = new DirectoryInfo(dir);
            var security = info.GetAccessControl();
            security.SetAccessRuleProtection(true, false);
            void Add(System.Security.Principal.SecurityIdentifier sid, FileSystemRights rights) =>
                security.AddAccessRule(new FileSystemAccessRule(sid, rights,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            Add(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl);
            Add(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl);
            Add(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl);
            var userRights = FileSystemRights.Read | FileSystemRights.Execute;
            if (usersMayCreateFiles) userRights |= FileSystemRights.Write;
            Add(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), userRights);
            info.SetAccessControl(security);
        }
        catch (Exception ex)
        {
            DebugLog.Write("Service", "could not protect " + dir + ": " + ex.Message);
        }
    }
}
