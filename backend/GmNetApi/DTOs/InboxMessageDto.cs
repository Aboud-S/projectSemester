using System;
namespace GmNetApi.DTOs;

public class InboxMessageDto
{
    public int Id { get; set; }
    public int SenderId { get; set; }
    public string SenderUsername { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; }
}