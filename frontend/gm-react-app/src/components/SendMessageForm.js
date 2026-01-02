import React, { useState, useEffect } from 'react';
import api from '../services/api';
import { sendMessage } from '../utils/messageCrypto';
import { v4 as uuidv4 } from 'uuid';
import { useAuth } from '../context/AuthContext';

const SendMessageForm = () => {
    const { user } = useAuth();
    const [plainText, setPlainText] = useState('');
    const [recipientId, setRecipientId] = useState('');
    const [users, setUsers] = useState([]);
    const [message, setMessage] = useState('');
    const [analysis, setAnalysis] = useState(null);
    const [error, setError] = useState('');
    const [passphrase, setPassphrase] = useState('');

    useEffect(() => {
        const fetchUsers = async () => {
            try {
                const response = await api.get('/message/users');
                setUsers(response.data);
            } catch (err) {
                console.error("Failed to fetch users:", err);
            }
        };
        fetchUsers();
    }, []);

    const handleSubmit = async (e) => {
        e.preventDefault();
        setError('');
        setMessage('');
        setAnalysis(null);

        if (!recipientId) {
            setError('Please select a recipient.');
            return;
        }

        try {
            const nonce = uuidv4();
            const timestamp = new Date().toISOString();
            const resData = await sendMessage({
                recipientId: parseInt(recipientId),
                plainText,
                nonce,
                timestamp,
                username: user?.username,
                passphrase
            });

            setMessage(resData?.message || 'Message sent');
            if (resData?.analysis) setAnalysis(resData.analysis);
            setPlainText('');
        } catch (err) {
            setError('Failed to send message. Please try again.');
        }
    };

    return (
        <div>
            <form onSubmit={handleSubmit}>
                <h2>Send Secure Message</h2>
                {message && <p style={{ color: 'green' }}>{message}</p>}
                {error && <p style={{ color: 'red' }}>{error}</p>}
                <div>
                    <label>Recipient:</label>
                    <select
                        value={recipientId}
                        onChange={(e) => setRecipientId(e.target.value)}
                        required
                    >
                        <option value="">Select a user</option>
                        {users
                            .filter(u => u.username.toLowerCase() !== 'admin') // filter by username
                            .map((user) => (
                                <option key={user.id} value={user.id}>
                                    {user.username}
                                </option>
                            ))
                        }
                    </select>


                </div>
                <div>
                    <label>Passphrase (to sign):</label>
                    <input
                        type="password"
                        value={passphrase}
                        onChange={(e) => setPassphrase(e.target.value)}
                        required
                    />
                </div>
                <div>
                    <label>Message:</label>
                    <textarea
                        value={plainText}
                        onChange={(e) => setPlainText(e.target.value)}
                        required
                        rows="4"
                        cols="50"
                    />
                </div>
                <button type="submit">Send Message</button>
            </form>

            {/* Only show analysis if the user is an Admin and analysis data exists */}
            {user?.role === 'Admin' && analysis && (
                <div>
                    <h3>Admin Analysis:</h3>
                    <p><strong>Shannon Entropy:</strong> {analysis.shannonEntropy}</p>
                    <h4>Byte Frequency Distribution:</h4>
                    <pre>{JSON.stringify(analysis.byteFrequencyDistribution, null, 2)}</pre>
                </div>
            )}
        </div>
    );
};

export default SendMessageForm;
