using System;
using Microsoft.AspNetCore.DataProtection;
using System.Security.Cryptography;

namespace GmNetApi.Services;

public interface IKeyProtectionService
{
    string ProtectToBase64(byte[] data);
    byte[] UnprotectFromBase64(string protectedBase64);
}

public class KeyProtectionService : IKeyProtectionService
{
    private readonly IDataProtector _protector;

    public KeyProtectionService(IDataProtectionProvider provider)
    {

        _protector = provider.CreateProtector("GmNetApi.PrivateKeyProtector");
    }

    public string ProtectToBase64(byte[] data)
    {
        var protectedBytes = _protector.Protect(data);
        return Convert.ToBase64String(protectedBytes);
    }

    public byte[] UnprotectFromBase64(string protectedBase64)
    {
        if (string.IsNullOrEmpty(protectedBase64)) return Array.Empty<byte>();
        byte[] data;
        try
        {
            data = Convert.FromBase64String(protectedBase64);
        }
        catch (FormatException)
        {
            // not base64 -> nothing we can do
            throw;
        }

        try
        {
            // Try to unprotect. If this fails, assume stored value is raw private key bytes and return as-is.
            var unprotected = _protector.Unprotect(data);
            return unprotected;
        }
        catch (CryptographicException)
        {
            // fallback: assume value was stored as raw private key bytes (base64 of key)
            return data;
        }
    }
}
