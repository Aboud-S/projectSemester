# Secure Hybrid Exchange System with Chinese and Quantum Algorithms

This project is a university assignment demonstrating the construction of a secure hybrid messaging system. It integrates classical cryptography using Chinese GM/T standards with a quantum key distribution (QKD) simulation.

## Project Goals

The primary academic goal is to demonstrate proficiency in:
- Designing and implementing a secure system architecture.
- Applying JWT for Authentication and Authorization.
- Implementing Digital Signatures using Chinese cryptography (SM2/SM3).
- Encrypting messages with the SM4 algorithm.
- Simulating Quantum Key Distribution using the BB84 protocol.
- Preventing Replay Attacks using Nonce and Timestamps.
- Building a secure logging system.
- Performing statistical analysis on encrypted data.

## Technologies Used

### Backend
- **Framework:** ASP.NET Core Web API (.NET 8)
- **Authentication:** JWT with HMAC Signature
- **Database:** Microsoft SQL Server
- **ORM:** Entity Framework Core (Code First)

### Cryptography
- **Digital Signature:** SM2
- **Hash Function:** SM3
- **Symmetric Encryption:** SM4

### Quantum/Hybrid Security
- **QKD Simulation:** BB84 Protocol (Software Simulation)
- **Session Key Generation:** The BB84 simulation generates a session key for SM4 encryption.

### Frontend
- **Framework:** React (JavaScript)
- **API Communication:** Axios

## Project Structure

The project is divided into two main parts:

- `/backend`: Contains the ASP.NET Core Web API.
- `/frontend`: Contains the React web application.

Detailed architecture for each part can be found in their respective `README.md` files.

## Running the Project

**Note:** Due to persistent environment issues during development, the backend project may not build successfully. The code is provided as a reference for the intended implementation.

### Prerequisites
- .NET 8 SDK
- Node.js and npm
- Microsoft SQL Server

### Backend
1.  Navigate to `backend/GmNetApi`.
2.  Update the `ConnectionStrings:DefaultConnection` in `appsettings.json` with your SQL Server credentials.
3.  Run `dotnet ef database update` to create the database.
4.  Run `dotnet run` to start the backend server.

### Frontend
1.  Navigate to `frontend/gm-react-app`.
2.  Run `npm install` to install dependencies.
3.  Run `npm start` to start the React development server.
4.  The application will be available at `http://localhost:3000`.
