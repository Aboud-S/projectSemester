import React from 'react';
import { useAuth } from '../context/AuthContext';
import { useNavigate, Link } from 'react-router-dom';
import SendMessageForm from '../components/SendMessageForm';
import './MainPage.css';

const MainPage = () => {
    const { user, logout } = useAuth();
    const navigate = useNavigate();

    const handleLogout = () => {
        logout();
        navigate('/');
    };

    return (
        <div className="main-page-container">
            <header className="main-header">
                <div className="welcome-message">
                    <h1>Welcome, <span>{user?.username}</span></h1>
                    <span className="user-role">{user?.role}</span>
                </div>

                <nav className="main-nav">
                    {user?.role !== 'Admin' && (
                        <Link to="/inbox">Inbox</Link>
                    )}

                    {user?.role === 'Admin' && (
                        <>
                            <Link to="/admin-dashboard">Admin Dashboard</Link>
                            <Link to="/logs">Logs</Link>
                        </>
                    )}

                    <button onClick={handleLogout} className="logout-button">
                        Logout
                    </button>
                </nav>
            </header>

            <main className="content-area">
                {user?.role !== 'Admin' && (
                    <div className="card">
                        <SendMessageForm />
                    </div>
                )}
            </main>
        </div>
    );
};

export default MainPage;
