import { useState } from 'react';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000';

function CheckRow({ check }) {
  return (
    <li className={`check check-${check.status}`}>
      <span className="check-label">{check.label}</span>
      <span className="check-status">{check.status}</span>
      <span className="check-points">{check.points}/{check.maxPoints}</span>
      <span className="check-detail">{check.detail}</span>
    </li>
  );
}

function Report({ report }) {
  if (!report) return null;
  return (
    <section className="report">
      <h2>
        Score {report.score === null ? '—' : `${report.score}/100`}
        {report.grade ? ` (grade ${report.grade})` : ''}
      </h2>
      {report.finalUrl && <p className="muted">Final URL: {report.finalUrl}</p>}
      {report.summary && <p>{report.summary}</p>}
      <ul className="checks">
        {report.checks.map((check) => <CheckRow key={check.id} check={check} />)}
      </ul>
      {report.recommendations.length > 0 && (
        <>
          <h3>Recommendations</h3>
          <ul>
            {report.recommendations.map((item) => <li key={item}>{item}</li>)}
          </ul>
        </>
      )}
    </section>
  );
}

function Trace({ trace }) {
  if (!trace) return null;
  return (
    <section className="trace">
      <h2>Agent trace</h2>
      <ol>
        {trace.map((entry) => (
          <li key={entry.step}>
            {entry.type === 'tool_call' ? (
              <>
                <strong>{entry.tool}</strong>
                <span className="muted"> ({entry.durationMs} ms)</span>
                <pre>{JSON.stringify(entry.result, null, 2)}</pre>
              </>
            ) : (
              <>
                <strong>final summary</strong>
                <p>{entry.text}</p>
              </>
            )}
          </li>
        ))}
      </ol>
    </section>
  );
}

export default function App() {
  const [url, setUrl] = useState('');
  const [mode, setMode] = useState('agent');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();
    setLoading(true);
    setError('');
    setResult(null);
    try {
      const endpoint = mode === 'agent' ? '/api/agent-scan' : '/api/scan';
      const response = await fetch(`${API_BASE_URL}${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Scan failed.');
      setResult(data);
    } catch (err) {
      setError(err.message || 'Could not reach the server.');
    } finally {
      setLoading(false);
    }
  }

  const report = result
    ? result.report || {
      score: result.score,
      grade: result.grade,
      finalUrl: result.finalUrl,
      summary: '',
      checks: result.checks,
      recommendations: result.checks.filter((c) => c.recommendation).map((c) => c.recommendation),
    }
    : null;

  return (
    <main className="app">
      <h1>Website Security Checker — Agent Edition</h1>
      <p>
        An agent inspects a site&apos;s HTTPS, TLS certificate, redirects,
        security headers and cookie flags, deciding which tools to call and
        explaining the result.
        Only scan sites you own or are authorised to check.
      </p>

      <form onSubmit={handleSubmit} className="scan-form">
        <input
          type="url"
          required
          placeholder="https://example.com"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
        />
        <select value={mode} onChange={(event) => setMode(event.target.value)}>
          <option value="agent">Agent scan</option>
          <option value="classic">Classic scan</option>
        </select>
        <button type="submit" disabled={loading}>
          {loading ? 'Scanning…' : 'Scan'}
        </button>
      </form>

      {error && <p className="error">{error}</p>}
      {result && result.mode && (
        <p className="muted">Model: {result.model} · mode: {result.mode} · steps: {result.steps}</p>
      )}
      <Report report={report} />
      {result && <Trace trace={result.trace} />}
    </main>
  );
}
