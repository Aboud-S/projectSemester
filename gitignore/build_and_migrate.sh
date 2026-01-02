#!/bin/bash

set -e

# --- Re-create all backend files with correct using statements ---

# Models
cat << 'EOF' > backend/GmNetApi/Models/User.cs
using System.ComponentModel.DataAnnotations;
namespace GmNetApi.Models;
public class User {
    [Key] public int Id { get; set; }
    [Required, StringLength(100)] public string Username { get; set; } = string.Empty;
    [Required] public string PasswordHash { get; set; } = string.Empty;
    public string Sm2PublicKey { get; set; } = string.Empty;
    public string Sm2PrivateKey { get; set; } = string.Empty;
}
EOF

cat << 'EOF' > backend/GmNetApi/Models/SecurityLog.cs
using System;
using System.ComponentModel.DataAnnotations;
namespace GmNetApi.Models;
public class SecurityLog {
    [Key] public int Id { get; set; }
    [Required] public int UserId { get; set; }
    [Required, StringLength(200)] public string EventType { get; set; } = string.Empty;
    [Required] public string EventDescription { get; set; } = string.Empty;
    [Required] public DateTime Timestamp { get; set; }
}
EOF

cat << 'EOF' > backend/GmNetApi/Models/NonceRecord.cs
using System;
using System.ComponentModel.DataAnnotations;
namespace GmNetApi.Models;
public class NonceRecord {
    [Key] public int Id { get; set; }
    [Required, StringLength(256)] public string Nonce { get; set; } = string.Empty;
    [Required] public DateTime Timestamp { get; set; }
}
EOF

# Data
cat << 'EOF' > backend/GmNetApi/Data/ApplicationDbContext.cs
using GmNetApi.Models;
using Microsoft.EntityFrameworkCore;
namespace GmNetApi.Data;
public class ApplicationDbContext : DbContext {
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : base(options) {}
    public DbSet<User> Users { get; set; }
    public DbSet<SecurityLog> SecurityLogs { get; set; }
    public DbSet<NonceRecord> NonceRecords { get; set; }
    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        base.OnModelCreating(modelBuilder);
        modelBuilder.Entity<User>().HasIndex(u => u.Username).IsUnique();
        modelBuilder.Entity<NonceRecord>().HasIndex(n => n.Nonce).IsUnique();
    }
}
EOF

cat << 'EOF' > backend/GmNetApi/Data/ApplicationDbContextFactory.cs
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Microsoft.Extensions.Configuration;
using System.IO;
using GmNetApi.Data;
namespace GmNetApi.Data {
    public class ApplicationDbContextFactory : IDesignTimeDbContextFactory<ApplicationDbContext> {
        public ApplicationDbContext CreateDbContext(string[] args) {
            IConfigurationRoot configuration = new ConfigurationBuilder().SetBasePath(Directory.GetCurrentDirectory()).AddJsonFile("appsettings.json").Build();
            var builder = new DbContextOptionsBuilder<ApplicationDbContext>();
            var connectionString = configuration.GetConnectionString("DefaultConnection");
            builder.UseSqlServer(connectionString);
            return new ApplicationDbContext(builder.Options);
        }
    }
}
EOF

# Services
cat << 'EOF' > backend/GmNetApi/Services/Sm3HashService.cs
using System.Text;
using Org.BouncyCastle.Crypto.Digests;
namespace GmNetApi.Services;
public class Sm3HashService {
    public byte[] ComputeHash(string message) {
        var data = Encoding.UTF8.GetBytes(message);
        var digest = new Sm3Digest();
        digest.BlockUpdate(data, 0, data.Length);
        var hash = new byte[digest.GetDigestSize()];
        digest.DoFinal(hash, 0);
        return hash;
    }
}
EOF

cat << 'EOF' > backend/GmNetApi/Services/Sm2SignatureService.cs
using Org.BouncyCastle.Asn1.GM;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Asn1.X9;
namespace GmNetApi.Services;
public class Sm2SignatureService {
    public (AsymmetricKeyParameter publicKey, AsymmetricKeyParameter privateKey) GenerateKeyPair() {
        X9ECParameters ecParams = GMNamedCurves.GetByName("sm2p256v1");
        ECDomainParameters domainParams = new ECDomainParameters(ecParams.Curve, ecParams.G, ecParams.N, ecParams.H, ecParams.GetSeed());
        var keyGenParams = new ECKeyGenerationParameters(domainParams, new SecureRandom());
        var generator = GeneratorUtilities.GetKeyPairGenerator("EC");
        generator.Init(keyGenParams);
        var keyPair = generator.GenerateKeyPair();
        return (keyPair.Public, keyPair.Private);
    }
    public byte[] Sign(byte[] messageHash, AsymmetricKeyParameter privateKey) {
        var signer = SignerUtilities.GetSigner("SM3withSM2");
        signer.Init(true, privateKey);
        signer.BlockUpdate(messageHash, 0, messageHash.Length);
        return signer.GenerateSignature();
    }
    public bool Verify(byte[] messageHash, byte[] signature, AsymmetricKeyParameter publicKey) {
        var signer = SignerUtilities.GetSigner("SM3withSM2");
        signer.Init(false, publicKey);
        signer.BlockUpdate(messageHash, 0, messageHash.Length);
        return signer.VerifySignature(signature);
    }
}
EOF

cat << 'EOF' > backend/GmNetApi/Services/Bb84SimulationService.cs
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
EOF

cat << 'EOF' > backend/GmNetApi/Services/Sm4EncryptionService.cs
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using System;
using System.Text;
namespace GmNetApi.Services;
public class Sm4EncryptionService {
    public byte[] Encrypt(string plainText, byte[] key) {
        var inputBytes = Encoding.UTF8.GetBytes(plainText);
        var keyParameter = new KeyParameter(key);
        var cipher = CipherUtilities.GetCipher("SM4/CBC/PKCS7Padding");
        var iv = new byte[16];
        var random = new SecureRandom();
        random.NextBytes(iv);
        var ivAndKey = new ParametersWithIV(keyParameter, iv);
        cipher.Init(true, ivAndKey);
        var cipherText = cipher.DoFinal(inputBytes);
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
EOF

cat << 'EOF' > backend/GmNetApi/Services/JwtService.cs
using System;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using GmNetApi.Models;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;
namespace GmNetApi.Services;
public class JwtService {
    private readonly IConfiguration _configuration;
    public JwtService(IConfiguration configuration) { _configuration = configuration; }
    public string GenerateToken(User user) {
        var tokenHandler = new JwtSecurityTokenHandler();
        var keyString = _configuration["Jwt:Key"];
        if (string.IsNullOrEmpty(keyString)) { throw new InvalidOperationException("JWT Key not configured."); }
        var key = Encoding.ASCII.GetBytes(keyString);
        var tokenDescriptor = new SecurityTokenDescriptor {
            Subject = new ClaimsIdentity(new[] {
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim(ClaimTypes.Name, user.Username)
            }),
            IssuedAt = DateTime.UtcNow,
            Expires = DateTime.UtcNow.AddHours(1),
            SigningCredentials = new SigningCredentials(new SymmetricSecurityKey(key), SecurityAlgorithms.HmacSha256Signature)
        };
        var token = tokenHandler.CreateToken(tokenDescriptor);
        return tokenHandler.WriteToken(token);
    }
}
EOF

cat << 'EOF' > backend/GmNetApi/Services/ReplayProtectionService.cs
using System;
using System.Linq;
using System.Threading.Tasks;
using GmNetApi.Data;
using GmNetApi.Models;
using Microsoft.EntityFrameworkCore;
namespace GmNetApi.Services;
public class ReplayProtectionService {
    private readonly ApplicationDbContext _context;
    private readonly TimeSpan _tolerance = TimeSpan.FromMinutes(5);
    public ReplayProtectionService(ApplicationDbContext context) { _context = context; }
    public async Task<bool> IsNonceValid(string nonce, DateTime timestamp) {
        if (Math.Abs((DateTime.UtcNow - timestamp).TotalMinutes) > _tolerance.TotalMinutes) { return false; }
        if (await _context.NonceRecords.AnyAsync(n => n.Nonce == nonce)) { return false; }
        _context.NonceRecords.Add(new NonceRecord { Nonce = nonce, Timestamp = timestamp });
        await _context.SaveChangesAsync();
        return true;
    }
}
EOF

cat << 'EOF' > backend/GmNetApi/Services/LoggingService.cs
using System;
using System.Threading.Tasks;
using GmNetApi.Data;
using GmNetApi.Models;
namespace GmNetApi.Services;
public class LoggingService {
    private readonly ApplicationDbContext _context;
    public LoggingService(ApplicationDbContext context) { _context = context; }
    public async Task LogSecurityEvent(int userId, string eventType, string description) {
        var log = new SecurityLog {
            UserId = userId, EventType = eventType, EventDescription = description, Timestamp = DateTime.UtcNow
        };
        _context.SecurityLogs.Add(log);
        await _context.SaveChangesAsync();
    }
}
EOF

cat << 'EOF' > backend/GmNetApi/Services/StatisticalAnalysisService.cs
using System;
using System.Collections.Generic;
using System.Linq;
namespace GmNetApi.Services;
public class StatisticalAnalysisService {
    public double CalculateShannonEntropy(byte[] data) {
        if (data == null || data.Length == 0) return 0.0;
        var byteCounts = new Dictionary<byte, int>();
        foreach (var b in data) {
            if (!byteCounts.ContainsKey(b)) { byteCounts[b] = 0; }
            byteCounts[b]++;
        }
        double entropy = 0.0;
        int dataLength = data.Length;
        foreach (var count in byteCounts.Values) {
            double probability = (double)count / dataLength;
            entropy -= probability * Math.Log(probability, 2);
        }
        return entropy;
    }
    public Dictionary<byte, int> GetByteFrequencyDistribution(byte[] data) {
        if (data == null) return new Dictionary<byte, int>();
        return data.GroupBy(b => b).ToDictionary(g => g.Key, g => g.Count());
    }
}
EOF

# DTOs
cat << 'EOF' > backend/GmNetApi/DTOs/RegisterDto.cs
using System.ComponentModel.DataAnnotations;
namespace GmNetApi.DTOs;
public class RegisterDto {
    [Required, StringLength(100, MinimumLength = 3)] public string Username { get; set; } = string.Empty;
    [Required, StringLength(100, MinimumLength = 6)] public string Password { get; set; } = string.Empty;
}
EOF

cat << 'EOF' > backend/GmNetApi/DTOs/LoginDto.cs
using System.ComponentModel.DataAnnotations;
namespace GmNetApi.DTOs;
public class LoginDto {
    [Required] public string Username { get; set; } = string.Empty;
    [Required] public string Password { get; set; } = string.Empty;
}
EOF

cat << 'EOF' > backend/GmNetApi/DTOs/UserDto.cs
namespace GmNetApi.DTOs;
public class UserDto {
    public int Id { get; set; }
    public string Username { get; set; } = string.Empty;
    public string Token { get; set; } = string.Empty;
}
EOF

cat << 'EOF' > backend/GmNetApi/DTOs/SendMessageDto.cs
using System;
using System.ComponentModel.DataAnnotations;
namespace GmNetApi.DTOs;
public class SendMessageDto {
    [Required] public string PlainText { get; set; } = string.Empty;
    [Required] public string Nonce { get; set; } = string.Empty;
    [Required] public DateTime Timestamp { get; set; }
}
EOF

cat << 'EOF' > backend/GmNetApi/DTOs/MessageResponseDto.cs
namespace GmNetApi.DTOs;
public class MessageResponseDto {
    public string OriginalMessage { get; set; } = string.Empty;
    public string EncryptedMessageBase64 { get; set; } = string.Empty;
    public string SignatureBase64 { get; set; } = string.Empty;
    public bool IsSignatureValid { get; set; }
    public double ShannonEntropy { get; set; }
    public object ByteFrequencyDistribution { get; set; } = new();
}
EOF

# Controllers
cat << 'EOF' > backend/GmNetApi/Controllers/AuthController.cs
using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using GmNetApi.Data;
using GmNetApi.DTOs;
using GmNetApi.Models;
using GmNetApi.Services;
using Microsoft.EntityFrameworkCore;
using BCrypt.Net;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.Pkcs;
namespace GmNetApi.Controllers;
[ApiController]
[Route("api/[controller]")]
public class AuthController : ControllerBase {
    private readonly ApplicationDbContext _context;
    private readonly JwtService _jwtService;
    private readonly Sm2SignatureService _sm2Service;
    private readonly LoggingService _loggingService;
    public AuthController(ApplicationDbContext context, JwtService jwtService, Sm2SignatureService sm2Service, LoggingService loggingService) {
        _context = context; _jwtService = jwtService; _sm2Service = sm2Service; _loggingService = loggingService;
    }
    [HttpPost("register")]
    public async Task<IActionResult> Register(RegisterDto registerDto) {
        if (await _context.Users.AnyAsync(u => u.Username == registerDto.Username)) { return BadRequest("Username already exists."); }
        var (publicKey, privateKey) = _sm2Service.GenerateKeyPair();
        var publicKeyBytes = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey).GetEncoded();
        var privateKeyBytes = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey).GetEncoded();
        var user = new User {
            Username = registerDto.Username,
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(registerDto.Password),
            Sm2PublicKey = Convert.ToBase64String(publicKeyBytes),
            Sm2PrivateKey = Convert.ToBase64String(privateKeyBytes)
        };
        _context.Users.Add(user);
        await _context.SaveChangesAsync();
        await _loggingService.LogSecurityEvent(user.Id, "UserRegistration", $"User '{user.Username}' registered successfully.");
        return Ok(new { message = "User registered successfully" });
    }
    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginDto loginDto) {
        var user = await _context.Users.FirstOrDefaultAsync(u => u.Username == loginDto.Username);
        if (user == null || !BCrypt.Net.BCrypt.Verify(loginDto.Password, user.PasswordHash)) {
            await _loggingService.LogSecurityEvent(0, "LoginFailed", $"Failed login attempt for username '{loginDto.Username}'.");
            return Unauthorized("Invalid credentials.");
        }
        var token = _jwtService.GenerateToken(user);
        await _loggingService.LogSecurityEvent(user.Id, "LoginSuccess", $"User '{user.Username}' logged in successfully.");
        return Ok(new UserDto { Id = user.Id, Username = user.Username, Token = token });
    }
}
EOF

cat << 'EOF' > backend/GmNetApi/Controllers/MessageController.cs
using System;
using System.Security.Claims;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using GmNetApi.Data;
using GmNetApi.DTOs;
using GmNetApi.Services;
using Microsoft.EntityFrameworkCore;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Asn1.X509;
using System.Linq;
using Org.BouncyCastle.Asn1.Pkcs;
namespace GmNetApi.Controllers;
[Authorize]
[ApiController]
[Route("api/[controller]")]
public class MessageController : ControllerBase {
    private readonly ApplicationDbContext _context;
    private readonly Sm3HashService _sm3HashService;
    private readonly Sm2SignatureService _sm2SignatureService;
    private readonly Sm4EncryptionService _sm4EncryptionService;
    private readonly Bb84SimulationService _bb84Service;
    private readonly ReplayProtectionService _replayProtectionService;
    private readonly LoggingService _loggingService;
    private readonly StatisticalAnalysisService _statisticalAnalysisService;
    public MessageController(ApplicationDbContext c, Sm3HashService sm3, Sm2SignatureService sm2, Sm4EncryptionService sm4, Bb84SimulationService bb84, ReplayProtectionService replay, LoggingService log, StatisticalAnalysisService stats) {
        _context = c; _sm3HashService = sm3; _sm2SignatureService = sm2; _sm4EncryptionService = sm4; _bb84Service = bb84; _replayProtectionService = replay; _loggingService = log; _statisticalAnalysisService = stats;
    }
    [HttpPost("send")]
    public async Task<IActionResult> SendMessage(SendMessageDto sendMessageDto) {
        var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
        if (userIdClaim == null) return Unauthorized();
        var userId = int.Parse(userIdClaim.Value);
        var user = await _context.Users.FindAsync(userId);
        if (user == null) return NotFound("User not found.");
        if (!await _replayProtectionService.IsNonceValid(sendMessageDto.Nonce, sendMessageDto.Timestamp)) {
            await _loggingService.LogSecurityEvent(userId, "ReplayAttack", "Invalid nonce or timestamp.");
            return BadRequest("Invalid nonce or timestamp. Possible replay attack.");
        }
        var sessionKey = _bb84Service.GenerateSharedKey();
        await _loggingService.LogSecurityEvent(userId, "QKD", "BB84 simulation completed.");
        var messageHash = _sm3HashService.ComputeHash(sendMessageDto.PlainText);
        var privateKey = PrivateKeyFactory.CreateKey(Convert.FromBase64String(user.Sm2PrivateKey));
        var signature = _sm2SignatureService.Sign(messageHash, privateKey);
        await _loggingService.LogSecurityEvent(userId, "DigitalSignature", "Message signed with SM2.");
        var encryptedMessage = _sm4EncryptionService.Encrypt(sendMessageDto.PlainText, sessionKey);
        var publicKey = PublicKeyFactory.CreateKey(Convert.FromBase64String(user.Sm2PublicKey));
        var isSignatureValid = _sm2SignatureService.Verify(messageHash, signature, publicKey);
        await _loggingService.LogSecurityEvent(userId, "SignatureVerification", $"Verification result: {isSignatureValid}");
        var entropy = _statisticalAnalysisService.CalculateShannonEntropy(encryptedMessage);
        var frequency = _statisticalAnalysisService.GetByteFrequencyDistribution(encryptedMessage);
        var response = new MessageResponseDto {
            OriginalMessage = sendMessageDto.PlainText,
            EncryptedMessageBase64 = Convert.ToBase64String(encryptedMessage),
            SignatureBase64 = Convert.ToBase64String(signature),
            IsSignatureValid = isSignatureValid,
            ShannonEntropy = entropy,
            ByteFrequencyDistribution = frequency.OrderBy(kv => kv.Key).ToDictionary(kv => kv.Key, kv => kv.Value)
        };
        return Ok(response);
    }
    [HttpGet("logs")]
    public async Task<IActionResult> GetLogs() {
        var logs = await _context.SecurityLogs.OrderByDescending(l => l.Timestamp).ToListAsync();
        return Ok(logs);
    }
}
EOF

cat << 'EOF' > backend/GmNetApi/Controllers/QkdController.cs
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using GmNetApi.Services;
using System;
namespace GmNetApi.Controllers;
[Authorize]
[ApiController]
[Route("api/[controller]")]
public class QkdController : ControllerBase {
    private readonly Bb84SimulationService _bb84Service;
    public QkdController(Bb84SimulationService bb84Service) { _bb84Service = bb84Service; }
    [HttpPost("simulate")]
    public IActionResult SimulateBb84() {
        try {
            var sessionKey = _bb84Service.GenerateSharedKey();
            return Ok(new { SessionKeyBase64 = Convert.ToBase64String(sessionKey) });
        } catch (Exception ex) {
            return BadRequest(new { message = ex.Message });
        }
    }
}
EOF

# Program.cs and appsettings.json
# (These are already correct from previous steps)

# --- Build and Migrate ---
echo ">>> Building and creating migration..."
export DOTNET_ROOT=~/.dotnet
export PATH="$PATH:$DOTNET_ROOT:$DOTNET_ROOT/tools"
dotnet ef migrations add InitialCreate --project backend/GmNetApi/GmNetApi.csproj --startup-project backend/GmNetApi/GmNetApi.csproj

echo ">>> Backend setup and migration complete."
