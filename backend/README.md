# Backend - GmNetApi

This directory contains the ASP.NET Core Web API for the secure hybrid messaging system.

## Architecture

The backend follows a standard layered architecture pattern to ensure separation of concerns and maintainability.

- **Controllers:** Handle incoming HTTP requests, validate input, and orchestrate the necessary services to produce a response.
  - `AuthController`: Manages user registration and login.
  - `MessageController`: Handles the core logic of sending secure messages, including signing, encrypting, and verifying. It also provides an endpoint to view security logs.
  - `QkdController`: Provides an endpoint to demonstrate the BB84 simulation independently.

- **Services:** Contain the core business logic of the application.
  - **Cryptography Services:**
    - `Sm3HashService`: Computes SM3 hashes.
    - `Sm2SignatureService`: Manages SM2 key generation, signing, and verification.
    - `Sm4EncryptionService`: Handles symmetric encryption and decryption of messages.
    - `Bb84SimulationService`: Simulates the BB84 protocol to generate a shared quantum-safe session key.
    - `StatisticalAnalysisService`: Performs analysis (Shannon entropy, byte frequency) on ciphertext.
  - **Application Services:**
    - `JwtService`: Generates and validates JWTs for user authentication.
    - `ReplayProtectionService`: Prevents replay attacks by validating nonces and timestamps.
    - `LoggingService`: Records security-critical events to the database.

- **Data:** Contains the Entity Framework Core `DbContext` and migrations for database interaction.
  - `ApplicationDbContext`: Defines the database schema and entity relationships.

- **Models:** Represent the core data structures of the application.
  - `User`: Stores user information, including credentials and SM2 keys.
  - `SecurityLog`: Represents a single security event log entry.
  - `NonceRecord`: Stores used nonces to prevent replay attacks.

- **DTOs (Data Transfer Objects):** Define the shape of data sent to and from the API to decouple the API layer from the internal data models.

## Security Considerations

- **Authentication:** Implemented using JWTs with HMAC signatures.
- **Confidentiality:** Messages are encrypted using the SM4 algorithm with a session key generated from a BB84 simulation.
- **Integrity & Non-Repudiation:** Achieved through SM2 digital signatures on the hash of the message (SM3).
- **Replay Attack Protection:** Each message requires a unique nonce and a timestamp, which are validated by the `ReplayProtectionService`.
- **Password Hashing:** User passwords are securely hashed using BCrypt before being stored in the database.
- **Key Storage:** For this academic project, SM2 keys are stored in the database. In a production environment, a secure key management system like Azure Key Vault or HashiCorp Vault should be used.
- **Dependencies:** The BouncyCastle library used has known vulnerabilities in the selected version. For a production system, these would need to be investigated and a secure version used.
