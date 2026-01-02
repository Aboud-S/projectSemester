using System;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using GmNetApi.Data;
using GmNetApi.DTOs;
using GmNetApi.Models;
using GmNetApi.Services;
using Microsoft.EntityFrameworkCore;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;

namespace GmNetApi.Controllers
{
    [Authorize]
    [ApiController]
    [Route("api/[controller]")]
    public class MessageController : ControllerBase
    {
        private readonly ApplicationDbContext _context;
        private readonly Sm3HashService _sm3HashService;
        private readonly Sm2SignatureService _sm2SignatureService;
        private readonly Sm4EncryptionService _sm4EncryptionService;
        private readonly Bb84SimulationService _bb84Service;
        private readonly ReplayProtectionService _replayProtectionService;
        private readonly LoggingService _logging_service;
        private readonly StatisticalAnalysisService _statisticalAnalysisService;
        private readonly IKeyProtectionService _keyProtectionService;

        public MessageController(
            ApplicationDbContext context,
            Sm3HashService sm3HashService,
            Sm2SignatureService sm2SignatureService,
            Sm4EncryptionService sm4EncryptionService,
            Bb84SimulationService bb84Service,
            ReplayProtectionService replayProtectionService,
            LoggingService loggingService,
            StatisticalAnalysisService statisticalAnalysisService,
            IKeyProtectionService keyProtectionService)
        {
            _context = context;
            _sm3HashService = sm3HashService;
            _sm2SignatureService = sm2SignatureService;
            _sm4EncryptionService = sm4EncryptionService;
            _bb84Service = bb84Service;
            _replayProtectionService = replayProtectionService;
            _logging_service = loggingService;
            _statisticalAnalysisService = statisticalAnalysisService;
            _keyProtectionService = keyProtectionService;
        }

        [HttpGet("users")]
        public async Task<IActionResult> GetUsers()
        {
            var currentUserId = int.Parse(User.FindFirst(ClaimTypes.NameIdentifier).Value);
            var users = await _context.Users
                .Where(u => u.Id != currentUserId)
                .Select(u => new UserListDto { Id = u.Id, Username = u.Username })
                .ToListAsync();
            return Ok(users);
        }

        [HttpPost("send")]
        public async Task<IActionResult> SendMessage(SendP2PMessageDto messageDto)
        {
            var senderId = int.Parse(User.FindFirst(ClaimTypes.NameIdentifier).Value);
            var sender = await _context.Users.FindAsync(senderId);
            var recipient = await _context.Users.FindAsync(messageDto.RecipientId);

            if (sender == null || recipient == null) return NotFound("Sender or recipient not found.");
            // Updated: pass senderId to enforce per-user nonce uniqueness
            if (!await _replayProtectionService.IsNonceValid(senderId, messageDto.Nonce, messageDto.Timestamp)) return BadRequest("Invalid nonce or timestamp.");

            // If client provided encrypted payloads (client-side crypto), just persist them
            if (!string.IsNullOrEmpty(messageDto.EncryptedMessage) && !string.IsNullOrEmpty(messageDto.EncryptedSessionKey) && !string.IsNullOrEmpty(messageDto.Signature))
            {
                var message = new Message
                {
                    SenderId = senderId,
                    RecipientId = messageDto.RecipientId,
                    EncryptedMessage = messageDto.EncryptedMessage,
                    EncryptedSessionKey = messageDto.EncryptedSessionKey,
                    Signature = messageDto.Signature,
                    Timestamp = messageDto.Timestamp
                };

                _context.Messages.Add(message);
                await _context.SaveChangesAsync();
                await _logging_service.LogSecurityEvent(senderId, "SendMessage", $"User {sender.Username} sent a message to {recipient.Username}.");

                // Role-based response
                if (User.IsInRole("Admin"))
                {
                    var encryptedMessageBytes = Convert.FromBase64String(messageDto.EncryptedMessage);
                    var entropy = _statisticalAnalysisService.CalculateShannonEntropy(encryptedMessageBytes);
                    var frequency = _statisticalAnalysisService.GetByteFrequencyDistribution(encryptedMessageBytes);
                    return Ok(new
                    {
                        message = "Message sent successfully.",
                        analysis = new
                        {
                            shannonEntropy = entropy,
                            byteFrequencyDistribution = frequency.OrderBy(kv => kv.Key).ToDictionary(kv => kv.Key, kv => kv.Value)
                        }
                    });
                }

                return Ok(new { message = "Message sent successfully." });
            }

            // Otherwise perform server-side encryption/signing (legacy path) using stored public keys/certificate
            var sessionKey = _bb84Service.GenerateSharedKey();
            var encryptedMessage = _sm4EncryptionService.Encrypt(messageDto.PlainText, sessionKey);

            // Use recipient.PublicKey (base64/PEM) stored in DB
            if (string.IsNullOrEmpty(recipient.PublicKey))
            {
                return BadRequest("Recipient does not have a registered public key.");
            }

            var recipientPublicKey = _sm2SignatureService.ReadPublicKeyFromPemOrBase64(recipient.PublicKey);
            if (recipientPublicKey == null)
            {
                return BadRequest("Recipient public key is invalid or unsupported format.");
            }
            var encryptedSessionKey = _sm2SignatureService.Encrypt(sessionKey, recipientPublicKey);
            var messageHash = _sm3HashService.ComputeHash(messageDto.PlainText);

            // If server kept protected private keys (not recommended), unprotect and sign. Prefer client-side signing.
            // Server does not store user private keys in this deployment. Require client-side signing to avoid using an empty/invalid private key.
            return BadRequest("Server-side signing is not available. Please sign the message on the client and include 'EncryptedMessage', 'EncryptedSessionKey' and 'Signature' fields.");

            // The legacy server-side signing path was removed to avoid NullReferenceExceptions when no private key is available.

            var messageObj = new Message
            {
                SenderId = senderId,
                RecipientId = messageDto.RecipientId,
                EncryptedMessage = Convert.ToBase64String(encryptedMessage),
                EncryptedSessionKey = Convert.ToBase64String(encryptedSessionKey),
                Signature = Convert.ToBase64String(_sm2SignatureService.Sign(messageHash, _sm2SignatureService.ReadPrivateKeyFromPemOrBase64(""))), // placeholder: server cannot sign without private key
                Timestamp = messageDto.Timestamp
            };

            _context.Messages.Add(messageObj);
            await _context.SaveChangesAsync();
            await _logging_service.LogSecurityEvent(senderId, "SendMessage", $"User {sender.Username} sent a message to {recipient.Username}.");

            if (User.IsInRole("Admin"))
            {
                var entropy = _statisticalAnalysisService.CalculateShannonEntropy(encryptedMessage);
                var frequency = _statisticalAnalysisService.GetByteFrequencyDistribution(encryptedMessage);
                return Ok(new
                {
                    message = "Message sent successfully.",
                    analysis = new
                    {
                        shannonEntropy = entropy,
                        byteFrequencyDistribution = frequency.OrderBy(kv => kv.Key).ToDictionary(kv => kv.Key, kv => kv.Value)
                    }
                });
            }

            return Ok(new { message = "Message sent successfully." });
        }

        [HttpGet("inbox")]
        public async Task<IActionResult> GetInbox()
        {
            var recipientId = int.Parse(User.FindFirst(ClaimTypes.NameIdentifier).Value);
            var messages = await _context.Messages
                .Where(m => m.RecipientId == recipientId)
                .Include(m => m.Sender)
                .Select(m => new InboxMessageDto { Id = m.Id, SenderId = m.SenderId, SenderUsername = m.Sender.Username, Timestamp = m.Timestamp })
                .OrderByDescending(m => m.Timestamp)
                .ToListAsync();
            return Ok(messages);
        }

        [HttpGet("view/{id}")]
        public async Task<IActionResult> ViewMessage(int id)
        {
            var recipientId = int.Parse(User.FindFirst(ClaimTypes.NameIdentifier).Value);
            var message = await _context.Messages.Include(m => m.Sender).FirstOrDefaultAsync(m => m.Id == id && m.RecipientId == recipientId);

            if (message == null) return NotFound("Message not found or you are not the recipient.");

            // Return encrypted payload and sender public material for client-side decryption and verification
            return Ok(new ViewMessageDto
            {
                Id = message.Id,
                SenderId = message.SenderId,
                SenderUsername = message.Sender.Username,
                EncryptedMessage = message.EncryptedMessage,
                EncryptedSessionKey = message.EncryptedSessionKey,
                Signature = message.Signature,
                SenderPublicKey = message.Sender.PublicKey,
                SenderCertificate = message.Sender.Certificate,
                Timestamp = message.Timestamp
            });
        }

        [HttpGet("logs")]
        [Authorize(Roles = "Admin")]
        public async Task<IActionResult> GetLogs()
        {
            var logs = await _context.SecurityLogs.OrderByDescending(l => l.Timestamp).ToListAsync();
            return Ok(logs);
        }

        [HttpGet("all")]
        [Authorize(Roles = "Admin")]
        public async Task<IActionResult> GetAllMessages()
        {
            var messages = await _context.Messages
                .Include(m => m.Sender)
                .Include(m => m.Recipient)
                .Select(m => new AdminMessageViewDto
                {
                    Id = m.Id,
                    SenderUsername = m.Sender.Username,
                    RecipientUsername = m.Recipient.Username,
                    Timestamp = m.Timestamp
                })
                .OrderByDescending(m => m.Timestamp)
                .ToListAsync();

            return Ok(messages);
        }

        [HttpGet("analysis/{id}")]
        [Authorize(Roles = "Admin")]
        public async Task<IActionResult> GetMessageAnalysis(int id)
        {
            var message = await _context.Messages.FindAsync(id);

            if (message == null)
            {
                return NotFound("Message not found.");
            }

            var encryptedMessageBytes = Convert.FromBase64String(message.EncryptedMessage);
            var entropy = _statisticalAnalysisService.CalculateShannonEntropy(encryptedMessageBytes);
            var frequency = _statisticalAnalysisService.GetByteFrequencyDistribution(encryptedMessageBytes);

            var analysisResult = new
            {
                messageId = message.Id,
                shannonEntropy = entropy,
                byteFrequencyDistribution = frequency.OrderBy(kv => kv.Key).ToDictionary(kv => kv.Key, kv => kv.Value)
            };

            await _logging_service.LogSecurityEvent(
                int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)),
                "AdminAnalysis",
                $"Admin user performed statistical analysis on message ID {id}."
            );

            return Ok(analysisResult);
        }
    }
}
