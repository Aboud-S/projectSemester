using System.Linq;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using GmNetApi.Data;
using GmNetApi.Services;
using Org.BouncyCastle.Crypto.Parameters;

namespace GmNetApi.Controllers
{
    [Authorize]
    [ApiController]
    [Route("api/[controller]")]
    public class UsersController : ControllerBase
    {
        private readonly ApplicationDbContext _context;
        private readonly Sm2SignatureService _sm2Service;

        public UsersController(ApplicationDbContext context, Sm2SignatureService sm2Service)
        {
            _context = context;
            _sm2Service = sm2Service;
        }

        [HttpGet("{id}/public")]
        public IActionResult GetPublicKey(int id)
        {
            var user = _context.Users.Find(id);
            if (user == null) return NotFound();

            string pemOrBase64 = string.IsNullOrEmpty(user.PublicKey) ? null : user.PublicKey;
            string spkiBase64 = null;
            string publicKeyHex = null;

            try
            {
                if (!string.IsNullOrEmpty(pemOrBase64))
                {
                    // Derive raw public key bytes (uncompressed) if we can parse the key
                    var pk = _sm2Service.ReadPublicKeyFromPemOrBase64(pemOrBase64);
                    if (pk is ECPublicKeyParameters ecPub)
                    {
                        var q = ecPub.Q.GetEncoded(false); // uncompressed (0x04 | X | Y)
                        publicKeyHex = System.BitConverter.ToString(q).Replace("-", "").ToLowerInvariant();
                    }

                    // Normalize SPKI base64:
                    // If the stored value is PEM, extract the base64 body. Otherwise assume it's already base64 DER.
                    var trimmed = pemOrBase64.Trim();
                    if (trimmed.StartsWith("-----BEGIN"))
                    {
                        // remove header/footer and newlines
                        var body = trimmed;
                        body = body.Replace("-----BEGIN PUBLIC KEY-----", "").Replace("-----END PUBLIC KEY-----", "");
                        body = body.Replace("\r", "").Replace("\n", "").Trim();
                        spkiBase64 = body;
                    }
                    else
                    {
                        // assume stored as base64 DER
                        spkiBase64 = trimmed;
                    }
                }
            }
            catch
            {
                // ignore parsing errors and return whatever available
            }

            return Ok(new { publicKeyPem = pemOrBase64, publicKeySpkiBase64 = spkiBase64, publicKeyHex = publicKeyHex });
        }
    }
}
