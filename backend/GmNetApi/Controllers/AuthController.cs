using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using GmNetApi.Data;
using GmNetApi.DTOs;
using GmNetApi.Models;
using GmNetApi.Services;
using Microsoft.EntityFrameworkCore;
using BCrypt.Net;
using Org.BouncyCastle.X509;

namespace GmNetApi.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly ApplicationDbContext _context;
        private readonly JwtService _jwtService;
        private readonly Sm2SignatureService _sm2Service;
        private readonly LoggingService _logging_service;
        private readonly IKeyProtectionService _keyProtectionService;
        private readonly CertificateAuthorityService _caService;

        public AuthController(ApplicationDbContext context, JwtService jwtService, Sm2SignatureService sm2Service, LoggingService loggingService, IKeyProtectionService keyProtectionService, CertificateAuthorityService caService)
        {
            _context = context;
            _jwtService = jwtService;
            _sm2Service = sm2Service;
            _logging_service = loggingService;
            _keyProtectionService = keyProtectionService; // keep injected for now if used elsewhere
            _caService = caService;
        }

        [HttpPost("register")]
        public async Task<IActionResult> Register(RegisterDto registerDto)
        {
            if (!ModelState.IsValid)
            {
                return BadRequest(ModelState);
            }

            if (await _context.Users.AnyAsync(u => u.Username == registerDto.Username))
            {
                return BadRequest("Username already exists.");
            }

            // Log incoming values for debugging (lengths only to avoid huge logs)
            var hasPub = !string.IsNullOrEmpty(registerDto.PublicKey);
            var hasCert = !string.IsNullOrEmpty(registerDto.Certificate);
            await _logging_service.LogSecurityEvent(0, "RegisterAttempt", $"Register attempt for '{registerDto.Username}'. PublicKey present: {hasPub}, Certificate present: {hasCert}.");

            if (hasCert)
            {
                if (!_caService.TryParseCertificate(registerDto.Certificate, out X509Certificate cert))
                {
                    await _logging_service.LogSecurityEvent(0, "RegisterWarning", $"Certificate parsing failed for user '{registerDto.Username}'. Certificate saved as provided.");
                }
                else
                {
                    var cn = cert.SubjectDN?.ToString();
                    await _logging_service.LogSecurityEvent(0, "RegisterInfo", $"Certificate parsed for user '{registerDto.Username}'. Subject: {cn}");
                }
            }

            if (hasPub)
            {
                try
                {
                    var pk = _sm2Service.ReadPublicKeyFromPemOrBase64(registerDto.PublicKey!);
                    if (pk == null)
                    {
                        await _logging_service.LogSecurityEvent(0, "RegisterWarning", $"PublicKey parsing returned null for user '{registerDto.Username}'. PublicKey saved as provided.");
                    }
                    else
                    {
                        await _logging_service.LogSecurityEvent(0, "RegisterInfo", $"PublicKey parsed for user '{registerDto.Username}'.");
                    }
                }
                catch (Exception ex)
                {
                    await _logging_service.LogSecurityEvent(0, "RegisterWarning", $"PublicKey parsing failed for user '{registerDto.Username}': {ex.Message}. PublicKey saved as provided.");
                }
            }

            var user = new User
            {
                Username = registerDto.Username,
                PasswordHash = BCrypt.Net.BCrypt.HashPassword(registerDto.Password), // we need to improve this and use diifernet hash
                Role = registerDto.Username.ToLower() == "admin" ? "Admin" : "User",
                PublicKey = registerDto.PublicKey ?? string.Empty,
                Certificate = registerDto.Certificate ?? string.Empty
            };

            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            await _logging_service.LogSecurityEvent(user.Id, "UserRegistration", $"User '{user.Username}' with role '{user.Role}' registered successfully. PublicKey length: {(user.PublicKey?.Length ?? 0)}, Certificate length: {(user.Certificate?.Length ?? 0)}");

            // Return stored values so frontend can confirm what was saved
            return Ok(new { message = "User registered successfully", publicKeyStored = user.PublicKey, certificateStored = user.Certificate });
        }

        [HttpPost("login")]
        public async Task<IActionResult> Login(LoginDto loginDto)
        {
            var user = await _context.Users.FirstOrDefaultAsync(u => u.Username == loginDto.Username);

            if (user == null || !BCrypt.Net.BCrypt.Verify(loginDto.Password, user.PasswordHash))
            {
                await _logging_service.LogSecurityEvent(0, "LoginFailed", $"Failed login attempt for username '{loginDto.Username}'.");
                return Unauthorized("Invalid credentials.");
            }

            var token = _jwtService.GenerateToken(user);

            await _logging_service.LogSecurityEvent(user.Id, "LoginSuccess", $"User '{user.Username}' logged in successfully.");

            return Ok(new UserDto
            {
                Id = user.Id,
                Username = user.Username,
                Token = token
            });
        }

        [HttpPost("cert/create")]
        public IActionResult CreateCertificate(CreateCertificateDto dto)
        {
            // Accept PEM or base64 DER public key
            byte[] publicKeyBytes;
            if (dto.PublicKeyBase64.TrimStart().StartsWith("-----BEGIN"))
            {
                // try to parse PEM -> extract SubjectPublicKeyInfo bytes
                var pk = _sm2Service.ReadPublicKeyFromPemOrBase64(dto.PublicKeyBase64);
                if (pk == null) return BadRequest("Invalid public key PEM.");
                // We don't have direct way to get SPKI bytes from AsymmetricKeyParameter here; require client to send base64 DER
                return BadRequest("Please send SubjectPublicKeyInfo as base64 DER for server certificate creation.");
            }

            try
            {
                publicKeyBytes = Convert.FromBase64String(dto.PublicKeyBase64);
            }
            catch
            {
                return BadRequest("PublicKeyBase64 is not valid base64.");
            }

            try
            {
                var pem = _caService.SignPublicKey(publicKeyBytes, dto.SubjectCN);
                return Ok(new { CertificatePem = pem });
            }
            catch (Exception ex)
            {
                return BadRequest($"Unable to create certificate: {ex.Message}");
            }
        }
    
    }
}
