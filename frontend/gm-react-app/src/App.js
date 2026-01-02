import React, { useContext } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider, AuthContext } from './context/AuthContext';
import LoginPage from './pages/LoginPage';
import MainPage from './pages/MainPage';
import LogsPage from './pages/LogsPage';
import InboxPage from './pages/InboxPage';
import MessageViewPage from './pages/MessageViewPage';
import AdminDashboardPage from './pages/AdminDashboardPage';
import MessageAnalysisPage from './pages/MessageAnalysisPage';
import ProtectedRoute from './components/ProtectedRoute';

// An AdminRoute component to protect routes that require admin privileges
const AdminRoute = ({ children }) => {
    const { user } = useContext(AuthContext);
    // It checks for authentication and if the user role is 'Admin'
    return user && user.role === 'Admin' ? children : <Navigate to="/main" />;
};


function App() {
    return (
        <AuthProvider>
            <Router>
                <div className="App">
                    <Routes>
                        <Route path="/" element={<LoginPage />} />
                        <Route
                            path="/main"
                            element={
                                <ProtectedRoute>
                                    <MainPage />
                                </ProtectedRoute>
                            }
                        />
                        <Route
                            path="/logs"
                            element={
                                <AdminRoute> {/* Also protect logs with AdminRoute */}
                                    <LogsPage />
                                </AdminRoute>
                            }
                        />
                        <Route
                            path="/inbox"
                            element={
                                <ProtectedRoute>
                                    <InboxPage />
                                </ProtectedRoute>
                            }
                        />
                        <Route
                            path="/message/:id"
                            element={
                                <ProtectedRoute>
                                    <MessageViewPage />
                                </ProtectedRoute>
                            }
                        />
                        {/* New Admin Routes */}
                        <Route
                            path="/admin-dashboard"
                            element={
                                <AdminRoute>
                                    <AdminDashboardPage />
                                </AdminRoute>
                            }
                        />
                        <Route
                            path="/analysis/:messageId"
                            element={
                                <AdminRoute>
                                    <MessageAnalysisPage />
                                </AdminRoute>
                            }
                        />
                    </Routes>
                </div>
            </Router>
        </AuthProvider>
    );
}

export default App;
