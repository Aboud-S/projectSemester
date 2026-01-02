using System;

namespace GmNetApi.DTOs;

public class ViewMessageDto
{
    public int Id { get; set; }
    public int SenderId { get; set; }
    public string SenderUsername { get; set; } = string.Empty;

    // Encrypted payloads (base64) returned to client for local decryption
    public string EncryptedMessage { get; set; } = string.Empty;
    public string EncryptedSessionKey { get; set; } = string.Empty;
    public string Signature { get; set; } = string.Empty;

    // Sender public material to verify signature
    public string SenderPublicKey { get; set; } = string.Empty;
    public string SenderCertificate { get; set; } = string.Empty;

    public DateTime Timestamp { get; set; }
}
