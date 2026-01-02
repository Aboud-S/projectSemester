import React, { useState, useEffect, useContext } from 'react';
import { useParams, Link } from 'react-router-dom';
import api from '../services/api';
import { AuthContext } from '../context/AuthContext';
import './MessageAnalysisPage.css';
import '../index.css';
// Alternative: Group byte frequencies into bins

const BarChart = ({ data, title }) => {
    // Group bytes into bins of 8 (0-7, 8-15, etc.)
    const bins = {};
    for (let i = 0; i < 256; i++) {
        const bin = Math.floor(i / 8);
        bins[bin] = (bins[bin] || 0) + (data[i] || 0);
    }

    const maxValue = Math.max(...Object.values(bins));

    return (
        <div className="chart-container">
            <h4>{title} (Grouped by 8-byte bins)</h4>
            <div className="chart">
                {Object.entries(bins).map(([bin, value]) => (
                    <div className="bar-wrapper" key={bin}>
                        <div
                            className="bar"
                            style={{
                                height: `${(value / maxValue) * 100}%`,
                                width: '90%'
                            }}
                            title={`Bytes ${bin * 8}-${bin * 8 + 7}: ${value} total occurrences`}
                        >
                            <span className="bar-value-tooltip">{value}</span>
                        </div>
                        <span className="bar-label">
                            {parseInt(bin) % 4 === 0 ? `${bin * 8}` : ''}
                        </span>
                    </div>
                ))}
            </div>
            <div className="x-axis-label">
                32 Bins (each representing 8 byte values)
            </div>
        </div>
    );
};
const MessageAnalysisPage = () => {
    const { messageId } = useParams();
    const [analysis, setAnalysis] = useState(null);
    const [isLoading, setIsLoading] = useState(true);
    const [error, setError] = useState('');
    const { user } = useContext(AuthContext);

    useEffect(() => {
        const fetchAnalysis = async () => {
            if (user?.role !== 'Admin') {
                setError('Access Denied: Admin role required.');
                setIsLoading(false);
                return;
            }
            try {
                const response = await api.get(`message/analysis/${messageId}`);
                setAnalysis(response.data);
                setIsLoading(false);
            } catch (err) {
                setError(`Failed to fetch analysis for message ID ${messageId}.`);
                console.error(err);
                setIsLoading(false);
            }
        };

        fetchAnalysis();
    }, [messageId, user]);

    if (isLoading) {
        return <div className="loading-container">Loading analysis...</div>;
    }

    if (error) {
        return <div className="error-container">{error}</div>;
    }

    return (
        <div className="analysis-container">
            <Link to="/admin-dashboard" className="nav-link back-link">
                &larr; Back to Dashboard
            </Link>
            <h2>Statistical Analysis for Message ID: {analysis?.messageId}</h2>
            
            <div className="analysis-metrics">
                <div className="metric-card">
                    <h3>Shannon Entropy</h3>
                    <p className="metric-value">{analysis?.shannonEntropy.toFixed(4)}</p>
                    <small>Measures the unpredictability (randomness) of the encrypted data. Higher is better.</small>
                </div>
            </div>

            {analysis?.byteFrequencyDistribution && (
                <div className="chart-card">
                    <BarChart 
                        data={analysis.byteFrequencyDistribution} 
                        title="Byte Frequency Distribution" 
                    />
                    <small>Shows how often each byte value (0-255) appears. A uniform distribution is ideal for strong encryption.</small>
                </div>
            )}
            
        </div>
    );
};

export default MessageAnalysisPage;
