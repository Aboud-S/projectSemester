using System;
using System.Linq;
using System.Security.Cryptography;
namespace GmNetApi.Services;
public class Bb84SimulationService {

    private const int KeySize = 128;
    
    public byte[] GenerateSharedKey() {

        var aliceBits = GenerateRandomBits(KeySize * 4);
        
        var aliceBases = GenerateRandomBits(KeySize * 4);
        var bobBases = GenerateRandomBits(KeySize * 4);
        
        var matchingBases = aliceBases.Zip(bobBases, (a, b) => a == b).ToArray();
        var siftedAliceKey = aliceBits.Where((bit, index) => matchingBases[index]).ToArray();
        
        if (siftedAliceKey.Length < KeySize / 8) { throw new InvalidOperationException("Key sifting resulted in a key that is too short."); }
        
        var sharedKey = new byte[KeySize / 8];
        for (int i = 0; i < sharedKey.Length; i++) {
            for (int j = 0; j < 8; j++) {
                if (siftedAliceKey[i * 8 + j]) { sharedKey[i] |= (byte)(1 << (7 - j)); }
            }
        }

        return sharedKey;
    }
    private bool[] GenerateRandomBits(int count) {
        var bytes = new byte[(count + 7) / 8];
        RandomNumberGenerator.Fill(bytes);
        var bits = new bool[count];
        for (int i = 0; i < count; i++) { bits[i] = (bytes[i / 8] & (1 << (i % 8))) != 0; }
        return bits;
    }
}
