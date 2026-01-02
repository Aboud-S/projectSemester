using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using GmNetApi.Services;
using System;
namespace GmNetApi.Controllers;
[Authorize]
[ApiController]
[Route("api/[controller]")]
public class QkdController : ControllerBase {
    
    private readonly Bb84SimulationService _bb84Service;
    
    public QkdController(Bb84SimulationService bb84Service) { _bb84Service = bb84Service; }
    
    [HttpPost("simulate")]
    public IActionResult SimulateBb84() {
        try {
            var sessionKey = _bb84Service.GenerateSharedKey();
            return Ok(new { SessionKeyBase64 = Convert.ToBase64String(sessionKey) });
        } catch (Exception ex) {
            return BadRequest(new { message = ex.Message });
        }
    }

}
