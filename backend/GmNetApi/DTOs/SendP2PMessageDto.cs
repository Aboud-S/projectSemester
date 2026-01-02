using System;
using System.ComponentModel.DataAnnotations;
namespace GmNetApi.DTOs;

public class SendP2PMessageDto
{
    [Required]
    public int RecipientId { get; set; }
    // PlainText optional if client sends encrypted content
    public string PlainText { get; set; } = string.Empty;
    // Client should provide already-encrypted message (base64) when using client-side crypto
    public string? EncryptedMessage { get; set; }
    // Client should provide already-encrypted session key (base64)
    public string? EncryptedSessionKey { get; set; }
    // Client should provide signature (base64) over the plaintext or agreed payload
    public string? Signature { get; set; }

    [Required]
    public string Nonce { get; set; } = string.Empty;
    [Required]
    public DateTime Timestamp { get; set; }
}