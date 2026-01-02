using System.ComponentModel.DataAnnotations;

namespace GmNetApi.DTOs;

public class CreateCertificateDto
{
    [Required]
    public string PublicKeyBase64 { get; set; } = string.Empty; // SubjectPublicKeyInfo DER base64 or PEM

    [Required]
    public string SubjectCN { get; set; } = string.Empty;
}
