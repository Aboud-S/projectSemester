import React, { useState } from 'react';
import LoginForm from '../components/LoginForm';
import RegisterForm from '../components/RegisterForm';
import './AuthPage.css';

const LoginPage = () => {
    const [showRegister, setShowRegister] = useState(false);

    return (
        <div className="auth-page">
            <div className="auth-card">
                <h1 className="auth-title">
                    {showRegister ? 'Create Account' : 'Welcome Back'}
                </h1>

                {!showRegister ? (
                    <>
                        <LoginForm />
                        <p className="auth-switch">
                            Don't have an account?
                            <span onClick={() => setShowRegister(true)}>
                                Register
                            </span>
                        </p>
                    </>
                ) : (
                    <>
                        <RegisterForm onRegisterSuccess={() => setShowRegister(false)} />
                        <p className="auth-switch">
                            Already have an account?
                            <span onClick={() => setShowRegister(false)}>
                                Login
                            </span>
                        </p>
                    </>
                )}
            </div>
        </div>
    );
};

export default LoginPage;
