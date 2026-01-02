using System;
using System.ComponentModel.DataAnnotations;
namespace GmNetApi.Models;
public class NonceRecord {

    [Key] public int Id { get; set; }
    [Required, StringLength(256)] public string Nonce { get; set; } = string.Empty;
    [Required] public DateTime Timestamp { get; set; }

    // Associate nonce with a specific user to enforce per-user uniqueness
    [Required] public int UserId { get; set; }

}
