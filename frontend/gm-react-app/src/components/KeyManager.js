import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';

export default function KeyManager({ onRegisterCompleted }) {
  const [passphrase, setPassphrase] = useState('');
  const [password, setPassword] = useState('');
  const [username, setUsername] = useState('');
  const [generating, setGenerating] = useState(false);
  const auth = useAuth();

  const handleGenerateAndRegister = async () => {
    setGenerating(true);
    try {
      // Delegate registration to AuthContext.register which handles key generation, cert request and storage
      const { regResp } = await auth.register({ username, password, passphrase, requestServerCert: true });
      if (regResp && (regResp.status === 200 || regResp.status === 201)) {
        onRegisterCompleted && onRegisterCompleted({ username });
      } else {
        console.debug('register response:', regResp?.status, regResp?.data);
        alert('Registration completed but server returned unexpected status. Check console.');
      }
    } catch (err) {
      console.error('KeyManager registration error:', err?.response?.data || err.message);
      alert('Registration failed: ' + (err?.response?.data?.message || err.message));
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div>
      <h3>Key Manager</h3>
      <input placeholder="username" value={username} onChange={e => setUsername(e.target.value)} />
      <input placeholder="password" type="password" value={password} onChange={e => setPassword(e.target.value)} />
      <input placeholder="passphrase" type="password" value={passphrase} onChange={e => setPassphrase(e.target.value)} />
      <button onClick={handleGenerateAndRegister} disabled={generating}>Generate Keys & Register</button>
    </div>
  );
}
