using System.Net.Http;
using System.Net.Sockets;

namespace AegisAV.Shared;

/// <summary>An error whose message is already written for end users.</summary>
public class FriendlyException : Exception
{
    public FriendlyException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>Turns exceptions into short, plain-language sentences for the UI.</summary>
public static class FriendlyErrors
{
    private const int ErrorSharingViolation = unchecked((int)0x80070020);
    private const int ErrorLockViolation = unchecked((int)0x80070021);
    private const int ErrorDiskFull = unchecked((int)0x80070070);

    public static string Describe(Exception ex)
    {
        if (ex is AggregateException agg && agg.InnerExceptions.Count == 1)
            ex = agg.InnerExceptions[0];

        return ex switch
        {
            FriendlyException f => f.Message,
            OperationCanceledException => "The operation was cancelled.",
            UnauthorizedAccessException => "Windows denied access. The file may be protected or in use by another user. Try running AegisAV as administrator.",
            FileNotFoundException => "The file no longer exists. It may have been moved or deleted already.",
            DirectoryNotFoundException => "The folder no longer exists.",
            PathTooLongException => "The file path is too long for Windows to handle.",
            IOException io when io.HResult is ErrorSharingViolation or ErrorLockViolation =>
                "The file is in use by another program. Close that program and try again.",
            IOException io when io.HResult == ErrorDiskFull => "Your disk is full. Free up some space and try again.",
            HttpRequestException or SocketException => "Couldn't connect. Check your internet connection and try again.",
            TimeoutException => "This took too long and was stopped. Please try again.",
            System.Security.Cryptography.CryptographicException => "The quarantined file could not be decrypted. It may have been quarantined on another computer or Windows account.",
            _ => "Something went wrong: " + ex.Message
        };
    }
}
