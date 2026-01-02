using System.ComponentModel.DataAnnotations;
namespace GmNetApi.DTOs;
public class RegisterDto {
    [Required, StringLength(100, MinimumLength = 3)] public string Username { get; set; } = string.Empty;
    [Required, StringLength(100, MinimumLength = 6)] public string Password { get; set; } = string.Empty;

    // Client should provide base64 or PEM encoded public key
    public string? PublicKey { get; set; }

    // Client should provide base64 or PEM encoded certificate
    public string? Certificate { get; set; }
}
