using System;
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace GmNetApi.Models;

public class Message
{
    [Key]
    public int Id { get; set; }

    [Required]
    public int SenderId { get; set; }
    [ForeignKey("SenderId")]
    public User Sender { get; set; } = null!;

    [Required]
    public int RecipientId { get; set; }
    [ForeignKey("RecipientId")]
    public User Recipient { get; set; } = null!;

    [Required]
    public string EncryptedMessage { get; set; } = string.Empty;

    [Required]
    public string EncryptedSessionKey { get; set; } = string.Empty;

    [Required]
    public string Signature { get; set; } = string.Empty;

    [Required]
    public DateTime Timestamp { get; set; }
}