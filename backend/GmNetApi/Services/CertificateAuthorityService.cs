using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Org.BouncyCastle.Crypto.Operators;

namespace GmNetApi.Services;

public class CertificateAuthorityService
{
    private readonly AsymmetricCipherKeyPair _caKeyPair;
    private readonly X509V3CertificateGenerator _certGen;
    private readonly X509Certificate _caCert;

    public CertificateAuthorityService()
    {
        // generate an ephemeral CA keypair for development/testing
        var keyGen = new RsaKeyPairGenerator();
        keyGen.Init(new KeyGenerationParameters(new SecureRandom(), 2048));
        _caKeyPair = keyGen.GenerateKeyPair();

        _certGen = new X509V3CertificateGenerator();

        var caName = new X509Name("CN=GmNetApi-Dev-CA");
        var serial = BigInteger.ProbablePrime(120, new Random());
        _certGen.SetSerialNumber(serial);
        _certGen.SetIssuerDN(caName);
        _certGen.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        _certGen.SetNotAfter(DateTime.UtcNow.AddYears(10));
        _certGen.SetSubjectDN(caName);
        _certGen.SetPublicKey(_caKeyPair.Public);
        _certGen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));

        // Use Asn1SignatureFactory to sign CA cert
        var sigFactory = new Asn1SignatureFactory("SHA256WithRSAEncryption", _caKeyPair.Private, new SecureRandom());
        _caCert = _certGen.Generate(sigFactory);
    }

    // Sign a SubjectPublicKeyInfo (DER bytes) and return PEM certificate
    public string SignPublicKey(byte[] subjectPublicKeyInfoBytes, string subjectCn)
    {
        var subjectSpki = SubjectPublicKeyInfo.GetInstance(subjectPublicKeyInfoBytes);
        var subjectPubKey = PublicKeyFactory.CreateKey(subjectSpki);

        var certGen = new X509V3CertificateGenerator();
        certGen.SetSerialNumber(BigInteger.ProbablePrime(120, new Random()));
        certGen.SetIssuerDN(_caCert.SubjectDN);
        certGen.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        certGen.SetNotAfter(DateTime.UtcNow.AddYears(5));
        certGen.SetSubjectDN(new X509Name($"CN={subjectCn}"));
        certGen.SetPublicKey(subjectPubKey);

        // Add basic extensions
        certGen.AddExtension(X509Extensions.BasicConstraints, false, new BasicConstraints(false));

        var sigFactory = new Asn1SignatureFactory("SHA256WithRSAEncryption", _caKeyPair.Private, new SecureRandom());
        var cert = certGen.Generate(sigFactory);

        // Export as PEM
        using var sw = new StringWriter();
        var pemWriter = new Org.BouncyCastle.OpenSsl.PemWriter(sw);
        pemWriter.WriteObject(cert);
        pemWriter.Writer.Flush();
        return sw.ToString();
    }

    // Simple validation: try to parse PEM certificate
    public bool TryParseCertificate(string pemOrBase64, out X509Certificate cert)
    {
        cert = null!;
        try
        {
            if (pemOrBase64.TrimStart().StartsWith("-----BEGIN"))
            {
                using var sr = new StringReader(pemOrBase64);
                var pemReader = new Org.BouncyCastle.OpenSsl.PemReader(sr);
                var obj = pemReader.ReadObject();
                if (obj is X509Certificate x) { cert = x; return true; }
                if (obj is X509CertificateParser) { /* not used */ }
            }
            else
            {
                // assume base64 DER
                var bytes = Convert.FromBase64String(pemOrBase64);
                cert = new X509CertificateParser().ReadCertificate(bytes);
                return true;
            }
        }
        catch
        {
            return false;
        }

        return false;
    }
}
