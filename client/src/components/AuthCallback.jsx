import React, { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api.js';

export default function AuthCallback({ onAuthenticated, onError }) {
  const [status, setStatus] = useState('Completing sign-in…');

  useEffect(() => {
    (async () => {
      const hash = window.location.hash.startsWith('#') ? window.location.hash.slice(1) : '';
      const hashParams = new URLSearchParams(hash);
      const queryParams = new URLSearchParams(window.location.search);

      const errDesc = hashParams.get('error_description') || queryParams.get('error_description') || queryParams.get('error');
      if (errDesc) {
        onError(errDesc);
        return;
      }

      const accessToken = hashParams.get('access_token');
      const refreshToken = hashParams.get('refresh_token');
      if (!accessToken) {
        onError('No authentication token received. Please try signing in again.');
        return;
      }

      try {
        const res = await apiFetch('/api/auth/session', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ access_token: accessToken, refresh_token: refreshToken }),
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok) {
          setStatus('Signed in! Redirecting…');
          onAuthenticated();
        } else {
          onError(data.error || 'Sign-in failed');
        }
      } catch {
        onError('Network error during sign-in');
      }
    })();
  }, [onAuthenticated, onError]);

  return (
    <div className="callback-screen">
      <div className="callback-box">
        <div className="spinner" />
        <p>{status}</p>
      </div>
    </div>
  );
}
