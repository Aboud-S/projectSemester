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
