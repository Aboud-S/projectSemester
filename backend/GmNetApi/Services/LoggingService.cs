using System;
using System.Threading.Tasks;
using GmNetApi.Data;
using GmNetApi.Models;
namespace GmNetApi.Services;
public class LoggingService {
    private readonly ApplicationDbContext _context;
    
    public LoggingService(ApplicationDbContext context) { _context = context; }
    
    public async Task LogSecurityEvent(int userId, string eventType, string description) {
        var log = new SecurityLog {
            UserId = userId, EventType = eventType, EventDescription = description, Timestamp = DateTime.UtcNow
        };
        _context.SecurityLogs.Add(log);
        await _context.SaveChangesAsync();
    }
}
