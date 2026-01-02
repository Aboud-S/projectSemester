# Frontend - React Application

This directory contains the React web application that serves as the user interface for the secure hybrid messaging system.

## Architecture

The frontend is a single-page application (SPA) built with React.

- **Components:** Reusable UI elements used across different pages.
  - `LoginForm`: Handles the user login form.
  - `RegisterForm`: Handles the user registration form.
  - `SendMessageForm`: Provides the interface for sending a secure message and displays the results of the cryptographic operations.
  - `ProtectedRoute`: A higher-order component that restricts access to certain routes to authenticated users only.

- **Pages:** Top-level components that represent the main views of the application.
  - `LoginPage`: The main entry point, containing both the login and registration forms.
  - `MainPage`: The primary page for authenticated users, allowing them to send messages and view results.
  - `LogsPage`: Displays the security logs retrieved from the backend.

- **Services:**
  - `api.js`: An Axios instance configured with the base URL of the backend API. It includes an interceptor to automatically add the user's JWT to the `Authorization` header of every request, simplifying authenticated API calls.

- **Context:**
  - `AuthContext.js`: A React Context that manages the application's authentication state. It provides a simple way to access the current user's data and token, as well as `login` and `logout` functions, to any component in the application.

- **Routing:**
  - `react-router-dom` is used to manage client-side routing between the different pages.

## Features

- **User Authentication:**
  - Users can register for a new account.
  - Users can log in to receive a JWT.
  - The application stores the JWT in `localStorage` to maintain the user's session.

- **Secure Messaging:**
  - Authenticated users can enter a text message to be sent securely.
  - The frontend generates a unique `nonce` (using the `uuid` library) and a `timestamp` for each message to protect against replay attacks.
  - On submission, the message is sent to the backend, which performs all cryptographic operations.

- **Results Display:**
  - After sending a message, the frontend displays a detailed breakdown of the results:
    - The original plaintext message.
    - The SM4-encrypted ciphertext (as a Base64 string).
    - The SM2 digital signature (as a Base64 string).
    - The result of the signature verification (Valid/Invalid).
    - The Shannon Entropy of the ciphertext.
    - The byte frequency distribution of the ciphertext (as a JSON object).

- **Log Viewer:**
  - Users can navigate to a dedicated page to view a table of all security events recorded by the backend.
