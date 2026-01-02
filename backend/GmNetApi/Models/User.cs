using System.ComponentModel.DataAnnotations;

namespace GmNetApi.Models;

public class User
{
    [Key]
    public int Id { get; set; }

    [Required]
    [StringLength(100)]
    public string Username { get; set; } = string.Empty;

    [Required]
    public string PasswordHash { get; set; } = string.Empty;

    
    [Required]
    public string Role { get; set; } = "User";

    // Store user's certificate (PEM or base64) provided by client
    public string? Certificate { get; set; }

    // Store user's public key (PEM or base64) provided by client
    public string? PublicKey { get; set; }
}
