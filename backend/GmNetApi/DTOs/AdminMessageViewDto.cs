namespace GmNetApi.DTOs
{
    public class AdminMessageViewDto
    {
        public int Id { get; set; }
        public string? SenderUsername { get; set; }
        public string? RecipientUsername { get; set; }
        public DateTime Timestamp { get; set; }
    }
}
