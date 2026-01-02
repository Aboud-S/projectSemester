import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import api from '../services/api';
import '../index.css'
const InboxPage = () => {
    const [messages, setMessages] = useState([]);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        const fetchInbox = async () => {
            try {
                const response = await api.get('/message/inbox');
                setMessages(response.data);
            } catch (error) {
                console.error('Failed to fetch inbox:', error);
            } finally {
                setLoading(false);
            }
        };

        fetchInbox();
    }, []);

    if (loading) {
        return <p>Loading inbox...</p>;
    }

    return (
        <div>
            <h1>Inbox</h1>
            <Link className="nav-link" to="/main">Back to Main Page</Link>
            <table border="1" style={{ width: '100%', marginTop: '10px' }}>
                <thead>
                    <tr>
                        <th>From</th>
                        <th>Received At</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>
                    {messages.length === 0 ? (
                        <tr>
                            <td colSpan="3">No messages</td>
                        </tr>
                    ) : (
                        messages.map((msg) => (
                            <tr key={msg.id}>
                                <td>{msg.senderUsername}</td>
                                <td>{new Date(msg.timestamp).toLocaleString()}</td>
                                <td>
                                    <Link to={`/message/${msg.id}`}>View</Link>
                                </td>
                            </tr>
                        ))
                    )}
                </tbody>
            </table>
        </div>
    );
};

export default InboxPage;
