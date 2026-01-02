using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using System.IO;

namespace GmNetApi.Services;

public class Sm2SignatureService
{

    public (AsymmetricKeyParameter publicKey, AsymmetricKeyParameter privateKey) GenerateKeyPair()
    {
        X9ECParameters ecParams = GMNamedCurves.GetByName("sm2p256v1");
        // math params to curve
        ECDomainParameters domainParams = new ECDomainParameters(ecParams.Curve, ecParams.G, ecParams.N, ecParams.H, ecParams.GetSeed());
        var keyGenParams = new ECKeyGenerationParameters(domainParams, new SecureRandom());

        var generator = GeneratorUtilities.GetKeyPairGenerator("EC");
        generator.Init(keyGenParams);

        var keyPair = generator.GenerateKeyPair();
        return (keyPair.Public, keyPair.Private);
    }

    public byte[] Sign(byte[] messageHash, AsymmetricKeyParameter privateKey)
    {
        var signer = SignerUtilities.GetSigner("SM3withSM2");
        signer.Init(true, privateKey);
        signer.BlockUpdate(messageHash, 0, messageHash.Length);
        return signer.GenerateSignature();
    }

    public bool Verify(byte[] messageHash, byte[] signature, AsymmetricKeyParameter publicKey)
    {
        var signer = SignerUtilities.GetSigner("SM3withSM2");
        signer.Init(false, publicKey);
        signer.BlockUpdate(messageHash, 0, messageHash.Length);
        return signer.VerifySignature(signature);
    }

    // Enc data with the publickey  hybrid encryption
    public byte[] Encrypt(byte[] data, AsymmetricKeyParameter publicKey)
    {
        var sm2Engine = new SM2Engine();
        sm2Engine.Init(true, new ParametersWithRandom(publicKey, new SecureRandom()));
        return sm2Engine.ProcessBlock(data, 0, data.Length);
    }

    // Dec data with the private key
    public byte[] Decrypt(byte[] encryptedData, AsymmetricKeyParameter privateKey)
    {
        var sm2Engine = new SM2Engine();
        sm2Engine.Init(false, privateKey);
        return sm2Engine.ProcessBlock(encryptedData, 0, encryptedData.Length);
    }

    // Helpers to read keys from PEM or base64 encoded SubjectPublicKeyInfo / PrivateKeyInfo
    public AsymmetricKeyParameter ReadPublicKeyFromPemOrBase64(string pemOrBase64)
    {
        if (string.IsNullOrEmpty(pemOrBase64)) return null!;

        // Try PEM
        if (pemOrBase64.TrimStart().StartsWith("-----BEGIN"))
        {
            using var reader = new StringReader(pemOrBase64);
            var pemReader = new PemReader(reader);
            var obj = pemReader.ReadObject();
            if (obj is AsymmetricKeyParameter akp) return akp;
            if (obj is SubjectPublicKeyInfo spki) return PublicKeyFactory.CreateKey(spki);
            return null!;
        }

        // Assume base64 DER
        try
        {
            var bytes = Convert.FromBase64String(pemOrBase64);
            var spki = SubjectPublicKeyInfo.GetInstance(bytes);
            return PublicKeyFactory.CreateKey(spki);
        }
        catch
        {
            throw new ArgumentException("Invalid public key format");
        }
    }

    public AsymmetricKeyParameter ReadPrivateKeyFromPemOrBase64(string pemOrBase64)
    {
        if (string.IsNullOrEmpty(pemOrBase64)) return null!;

        if (pemOrBase64.TrimStart().StartsWith("-----BEGIN"))
        {
            using var reader = new StringReader(pemOrBase64);
            var pemReader = new PemReader(reader);
            var obj = pemReader.ReadObject();
            if (obj is AsymmetricCipherKeyPair pair) return pair.Private;
            if (obj is AsymmetricKeyParameter key) return key;
            if (obj is PrivateKeyInfo pki) return PrivateKeyFactory.CreateKey(pki);
            return null!;
        }

        try
        {
            var bytes = Convert.FromBase64String(pemOrBase64);
            var pki = PrivateKeyInfo.GetInstance(bytes);
            return PrivateKeyFactory.CreateKey(pki);
        }
        catch
        {
            throw new ArgumentException("Invalid private key format");
        }
    }

}