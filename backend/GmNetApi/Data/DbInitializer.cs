using GmNetApi.Models;
using BCrypt.Net;

namespace GmNetApi.Data
{
	public static class DbInitializer
	{
		public static void Seed(ApplicationDbContext context)
		{
			var admin = context.Users.FirstOrDefault(u => u.Username == "admin");

			if (admin == null)
			{
				admin = new User
				{
					Username = "admin",
					PasswordHash = BCrypt.Net.BCrypt.HashPassword("Admin@123"),
					Role = "Admin",
					Certificate = string.Empty,
					PublicKey = string.Empty
				};

				context.Users.Add(admin);
				context.SaveChanges();
			}
			else
			{
				admin.Role = "Admin";
				// Ensure existing records have non-null values to avoid SqlNullValueException
				if (admin.Certificate == null) admin.Certificate = string.Empty;
				if (admin.PublicKey == null) admin.PublicKey = string.Empty;
				context.SaveChanges();
			}
		}

	}
}
