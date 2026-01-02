import React, { useState, useEffect, useContext } from 'react';
import { Link } from 'react-router-dom';
import api from '../services/api';
import { AuthContext } from '../context/AuthContext';
import './AdminDashboardPage.css'; // Assuming you will create this CSS file for styling
import '../index.css';
const AdminDashboardPage = () => {
    const [messages, setMessages] = useState([]);
    const [isLoading, setIsLoading] = useState(true);
    const [error, setError] = useState('');
    const { user } = useContext(AuthContext);

    useEffect(() => {
        const fetchMessages = async () => {
            if (user?.role !== 'Admin') {
                setError('Access Denied: Admin role required.');
                setIsLoading(false);
                return;
            }
            try {
                const response = await api.get('/message/all');
                setMessages(response.data);
                setIsLoading(false);
            } catch (err) {
                setError('Failed to fetch messages. Please try again later.');
                console.error(err);
                setIsLoading(false);
            }
        };

        fetchMessages();
    }, [user]);

    if (isLoading) {
        return <div className="loading-container">Loading messages...</div>;
    }

    if (error) {
        return <div className="error-container">{error}</div>;
    }

    return (
        <div className="admin-dashboard-container">
            <Link className="nav-link" to="/main">Back to Main Page</Link>
            <h2>Admin Dashboard: All Messages</h2>
            <p>This panel displays all messages exchanged across the system.</p>
            
            {messages.length === 0 ? (
                <p>No messages have been sent yet.</p>
            ) : (
                <table className="messages-table">
                    <thead>
                        <tr>
                            <th>Message ID</th>
                            <th>Sender</th>
                            <th>Recipient</th>
                            <th>Timestamp</th>
                            <th>Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        {messages.map((msg) => (
                            <tr key={msg.id}>
                                <td>{msg.id}</td>
                                <td>{msg.senderUsername}</td>
                                <td>{msg.recipientUsername}</td>
                                <td>{new Date(msg.timestamp).toLocaleString()}</td>
                                <td>
                                    <Link to={`/analysis/${msg.id}`} className="action-link">
                                        View Analysis
                                    </Link>
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            )}
        </div>
    );
};

export default AdminDashboardPage;
