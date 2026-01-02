import React, { createContext, useState, useContext } from 'react';
import { jwtDecode } from 'jwt-decode';
import api from '../services/api';
import { generateSM2KeyPair, makePrivatePemFromHex, encryptPrivateKeyPem, encryptString } from '../utils/crypto';
import { storeEncryptedPrivateKey } from '../utils/storage';
import { spkiDerBase64FromPublicHex, derBase64ToPem } from '../utils/spki';

const AuthContext = createContext(null);

// A helper function to extract user info from the token

const getUserFromToken = (token) => {
    if (!token) return null;
    try {
        const decoded = jwtDecode(token);
        // This is the fix: Check for the full claim name OR the short name 'role'.
        const role = decoded['http://schemas.microsoft.com/ws/2008/06/identity/claims/role'] || decoded.role;
        // Also get the username from the correct claim
        const username = decoded['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name'] || decoded.unique_name;

        return { username, token, role };
    } catch (error) {
        console.error("Failed to decode token:", error);
        return null;
    }
};


export const AuthProvider = ({ children }) => {
    const [user, setUser] = useState(() => {
        const token = localStorage.getItem('token');
        return getUserFromToken(token);
    });

    const login = (userData) => {
        localStorage.setItem('token', userData.token);
        const userProfile = getUserFromToken(userData.token);
        setUser(userProfile);
    };

    const logout = () => {
        localStorage.removeItem('token');
        setUser(null);
    };

    // New: register flow that generates SM2 keys, requests server cert, encrypts and stores private key
    const register = async ({ username, password, passphrase, requestServerCert = true }) => {
        // Generate keys
        const pair = generateSM2KeyPair();
        const privatePem = makePrivatePemFromHex(pair.privateKeyHex);

        // Make SPKI DER base64 and PEM
        const publicSpkiBase64 = spkiDerBase64FromPublicHex(pair.publicKeyHex);
        const publicSpkiPem = derBase64ToPem(publicSpkiBase64, 'PUBLIC KEY');

        let certificatePem = null;
        try {
            if (requestServerCert) {
                // Server expects SPKI DER base64; use api instance which has baseURL '/api'
                const resp = await api.post('/auth/cert/create', { publicKeyBase64: publicSpkiBase64, subjectCN: username });
                // Support various response shapes
                certificatePem = resp.data?.certificatePem || resp.data?.certificate || resp.data?.cert || resp.data?.certificate_pem || null;
                if (!certificatePem) {
                    console.warn('cert/create returned no certificate in expected fields', resp.data);
                }
            }
        } catch (err) {
            console.warn('Request for server certificate failed, proceeding without certificate:', err?.response?.data || err.message);
            certificatePem = null;
        }

        // Encrypt private key PEM with passphrase
        const encrypted = await encryptPrivateKeyPem(privatePem, passphrase || '');
        // Store encrypted private key in IndexedDB with key id = username
        await storeEncryptedPrivateKey(username, encrypted);

        // Also encrypt and store raw privateKeyHex for quick signing operations
        try {
            const encHex = await encryptString(pair.privateKeyHex, passphrase || '');
            await storeEncryptedPrivateKey(`${username}:hex`, encHex);
        } catch (err) {
            console.warn('Failed to store encrypted private hex:', err);
        }

        // Prepare registration payload. Send both SPKI PEM and SPKI DER base64 to maximize backend compatibility.
        const payload = {
            username,
            password,
            publicKey: publicSpkiPem,
            publicKeySpkiBase64: publicSpkiBase64,
            certificate: certificatePem
        };

        // Debug log payload
        console.debug('Registration payload about to be sent:', payload);

        try {
            const regResp = await api.post('/auth/register', payload);
            // Log response for debugging if server doesn't populate fields
            console.debug('register response status:', regResp?.status);
            console.debug('register response data:', regResp?.data);
            return { regResp, encrypted };
        } catch (err) {
            console.error('Registration failed:', err?.response?.data || err.message);
            throw err;
        }
    };

    return (
        <AuthContext.Provider value={{ user, login, logout, register }}>
            {children}
        </AuthContext.Provider>
    );
};

export const useAuth = () => {
    return useContext(AuthContext);
};
export { AuthContext };