import React, { useState, useEffect } from 'react';
import { useParams, Link } from 'react-router-dom';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';
import { receiveMessage } from '../utils/messageCrypto';

const MessageViewPage = () => {
    const { id } = useParams();
    const { user } = useAuth();
    const [message, setMessage] = useState(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');

    // local decrypt UI state
    const [passphrase, setPassphrase] = useState('');
    const [decryptedMessage, setDecryptedMessage] = useState(null);
    const [isSignatureValid, setIsSignatureValid] = useState(null);
    const [decrypting, setDecrypting] = useState(false);
    const [decryptError, setDecryptError] = useState('');

    useEffect(() => {
        const fetchMessage = async () => {
            try {
                const response = await api.get(`/message/view/${id}`);
                setMessage(response.data);
            } catch (err) {
                setError('Failed to load message. You may not be the recipient.');
            } finally {
                setLoading(false);
            }
        };

        fetchMessage();
    }, [id]);

    const handleDecrypt = async () => {
        setDecryptError('');
        setDecryptedMessage(null);
        setIsSignatureValid(null);
        if (!message) return setDecryptError('No message to decrypt');
        if (!user || !user.username) return setDecryptError('No logged-in user');
        setDecrypting(true);
        try {
            const res = await receiveMessage({ message, username: user.username, passphrase });
            setDecryptedMessage(res.decryptedMessage);
            setIsSignatureValid(!!res.isSignatureValid);
            // update message preview fields for easier debugging
            setMessage(prev => ({ ...prev, decryptedMessage: res.decryptedMessage, isSignatureValid: !!res.isSignatureValid }));
        } catch (err) {
            console.error('Decrypt/verify failed', err);
            setDecryptError(err?.message || 'Decrypt or verification failed');
        } finally {
            setDecrypting(false);
        }
    };

    if (loading) {
        return <p>Loading message...</p>;
    }

    if (error) {
        return (
            <div>
                <p style={{ color: 'red' }}>{error}</p>
                <Link to="/inbox">Back to Inbox</Link>
            </div>
        );
    }

    return (
        <div>
            <h1>Message Details</h1>
            <Link to="/inbox">Back to Inbox</Link>
            {message && (
                <div style={{ marginTop: '20px' }}>
                    <p><strong>From:</strong> {message.senderUsername}</p>
                    <p><strong>Received:</strong> {new Date(message.timestamp).toLocaleString()}</p>

                    <div style={{ marginTop: 12 }}>
                        <label><strong>Signature status:</strong> </label>
                        <span style={{ marginLeft: 8 }}>{isSignatureValid === null ? (message.isSignatureValid ? 'Unknown (server)' : 'Unknown') : (isSignatureValid ? 'Valid' : 'Invalid')}</span>
                    </div>

                    <hr />

                    <h3>Decrypt & Verify</h3>
                    <div>
                        <label>Passphrase: </label>
                        <input type="password" value={passphrase} onChange={e => setPassphrase(e.target.value)} />
                        <button onClick={handleDecrypt} disabled={decrypting} style={{ marginLeft: 8 }}>{decrypting ? 'Decrypting...' : 'Decrypt & Verify'}</button>
                        {decryptError && <p style={{ color: 'red' }}>{decryptError}</p>}
                    </div>

                    <hr />

                    <h3>Message Content:</h3>
                    <p>{decryptedMessage ?? message.decryptedMessage ?? '(not decrypted yet)'}</p>

                </div>
            )}
        </div>
    );
};

export default MessageViewPage;
