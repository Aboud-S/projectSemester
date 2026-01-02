using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters; // to use keyparams and paramswithIV
using Org.BouncyCastle.Security; // to generate random secure numbers 
using System;
using System.Text;
namespace GmNetApi.Services;

public class Sm4EncryptionService {

    public byte[] Encrypt(string plainText, byte[] key) {

        var inputBytes = Encoding.UTF8.GetBytes(plainText);
        var keyParameter = new KeyParameter(key); /// because bouncy need obj type (keyparams) so we wrap key bytes to this 
        
        // ???? ?????? = ??? ?????? ?????
        var cipher = CipherUtilities.GetCipher("SM4/CBC/PKCS7Padding"); // 16 byte block size 
        var iv = new byte[16];
        var random = new SecureRandom();
        
        random.NextBytes(iv);
        
        var ivAndKey = new ParametersWithIV(keyParameter, iv);
        
        cipher.Init(true, ivAndKey);
        
        var cipherText = cipher.DoFinal(inputBytes);

        // we mix iv with cihpertext beacuse we need it in decrypt
        var result = new byte[iv.Length + cipherText.Length];
        Buffer.BlockCopy(iv, 0, result, 0, iv.Length);
        Buffer.BlockCopy(cipherText, 0, result, iv.Length, cipherText.Length);
        
        return result;
    
    }

    public string Decrypt(byte[] cipherTextWithIv, byte[] key) {
        
        var iv = new byte[16];
        Buffer.BlockCopy(cipherTextWithIv, 0, iv, 0, iv.Length);
        
        var cipherText = new byte[cipherTextWithIv.Length - iv.Length];
        Buffer.BlockCopy(cipherTextWithIv, iv.Length, cipherText, 0, cipherText.Length);
        
        var keyParameter = new KeyParameter(key);
        var ivAndKey = new ParametersWithIV(keyParameter, iv);

        var cipher = CipherUtilities.GetCipher("SM4/CBC/PKCS7Padding");
        
        cipher.Init(false, ivAndKey);
        
        var decryptedBytes = cipher.DoFinal(cipherText);
        
        return Encoding.UTF8.GetString(decryptedBytes);
    }

}
