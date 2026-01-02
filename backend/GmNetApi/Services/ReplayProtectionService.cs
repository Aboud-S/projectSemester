using System;
using System.Linq;
using System.Threading.Tasks;
using GmNetApi.Data;
using GmNetApi.Models;
using Microsoft.EntityFrameworkCore;
namespace GmNetApi.Services;

public class ReplayProtectionService {
    
    private readonly ApplicationDbContext _context;
    private readonly TimeSpan _tolerance = TimeSpan.FromMinutes(5);
    
    public ReplayProtectionService(ApplicationDbContext context) { _context = context; }
    
    // Enforce per-user uniqueness: require userId and check unique index at DB level
    public async Task<bool> IsNonceValid(int userId, string nonce, DateTime timestamp) {
        
        if (Math.Abs((DateTime.UtcNow - timestamp).TotalMinutes) > _tolerance.TotalMinutes) { return false; }

        // Check per-user existing nonce
        if (await _context.NonceRecords.AnyAsync(n => n.UserId == userId && n.Nonce == nonce)) { return false; }

        _context.NonceRecords.Add(new NonceRecord { UserId = userId, Nonce = nonce, Timestamp = timestamp });

        try
        {
            await _context.SaveChangesAsync();
        }
        catch (DbUpdateException)
        {
            // Possible race condition or unique constraint violation -> treat as nonce reuse
            return false;
        }

        return true;
    
    }
}
