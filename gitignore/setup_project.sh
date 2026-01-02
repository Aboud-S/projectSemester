#!/bin/bash

# Exit immediately if a command exits with a non-zero status.
set -e

# --- 1. Install .NET SDK ---
echo ">>> Installing .NET 8 SDK..."
if [ ! -d "$HOME/.dotnet" ]; then
    wget https://dot.net/v1/dotnet-install.sh -O dotnet-install.sh
    chmod +x ./dotnet-install.sh
    ./dotnet-install.sh --channel 8.0
else
    echo ".NET SDK already installed."
fi
export DOTNET_ROOT=$HOME/.dotnet
export PATH=$PATH:$DOTNET_ROOT:$DOTNET_ROOT/tools

# --- 2. Backend Setup ---
echo ">>> Setting up backend..."
dotnet new webapi -o backend/GmNetApi

# Add NuGet packages
echo ">>> Adding NuGet packages..."
dotnet add backend/GmNetApi/GmNetApi.csproj package Microsoft.EntityFrameworkCore.SqlServer --version 8.0.6
dotnet add backend/GmNetApi/GmNetApi.csproj package Microsoft.EntityFrameworkCore.Tools --version 8.0.6
dotnet add backend/GmNetApi/GmNetApi.csproj package BouncyCastle.Cryptography --version 2.4.0
dotnet add backend/GmNetApi/GmNetApi.csproj package Microsoft.AspNetCore.Authentication.JwtBearer --version 8.0.6
dotnet add backend/GmNetApi/GmNetApi.csproj package BCrypt.Net-Next --version 4.0.3

# Create directories
echo ">>> Creating backend directories..."
mkdir -p backend/GmNetApi/Models backend/GmNetApi/Data backend/GmNetApi/Services backend/GmNetApi/DTOs backend/GmNetApi/Controllers

# --- 3. Frontend Setup ---
echo ">>> Setting up frontend..."
npx create-react-app frontend/gm-react-app
npm install axios react-router-dom uuid --prefix frontend/gm-react-app

# Create directories
echo ">>> Creating frontend directories..."
rm -f frontend/gm-react-app/src/App.css frontend/gm-react-app/src/App.test.js frontend/gm-react-app/src/logo.svg frontend/gm-react-app/src/reportWebVitals.js frontend/gm-react-app/src/setupTests.js
mkdir -p frontend/gm-react-app/src/components frontend/gm-react-app/src/pages frontend/gm-react-app/src/services frontend/gm-react-app/src/context

echo ">>> Project setup complete."
