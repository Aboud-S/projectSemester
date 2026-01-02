using System.Text;
using Org.BouncyCastle.Crypto.Digests;

namespace GmNetApi.Services;

public class Sm3HashService
{
    public byte[] ComputeHash(string message)
    {
        var data = Encoding.UTF8.GetBytes(message);
        var digest = new SM3Digest();
        digest.BlockUpdate(data, 0, data.Length);
        var hash = new byte[digest.GetDigestSize()]; // 32 byte -> 256 bit
        digest.DoFinal(hash, 0);
        return hash;
    }
}
