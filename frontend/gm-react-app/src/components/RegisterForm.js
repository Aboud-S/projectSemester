import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';

const RegisterForm = ({ onRegisterSuccess }) => {
    const [username, setUsername] = useState('');
    const [password, setPassword] = useState('');
    const [passphrase, setPassphrase] = useState('');
    const [message, setMessage] = useState('');
    const [error, setError] = useState('');
    const auth = useAuth();

    const handleSubmit = async (e) => {
        e.preventDefault();
        setError('');
        setMessage('');

        try {
            const { regResp } = await auth.register({ username, password, passphrase, requestServerCert: true });
            setMessage('Registration successful! Redirecting to login...');

            console.debug('server register response:', regResp?.status, regResp?.data);

            setTimeout(() => {
                onRegisterSuccess();
            }, 1500);
        } catch (err) {
            const errorMessage = err?.response?.data?.message || err?.response?.data || err?.message || 'Registration failed.';
            setError(errorMessage);
        }
    };

    return (
        <form onSubmit={handleSubmit}>
            <h2>Register</h2>

            {message && <p style={{ color: 'green' }}>{message}</p>}
            {error && <p style={{ color: 'red' }}>{error}</p>}

            <div>
                <label>Username:</label>
                <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    required
                />
            </div>

            <div>
                <label>Password:</label>
                <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                />
            </div>

            <div>
                <label>Passphrase (encrypt private key):</label>
                <input
                    type="password"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                />
            </div>

            <button type="submit">Register</button>
        </form>
    );
};

export default RegisterForm;
