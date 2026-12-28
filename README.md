# Phish-Guard

Phish-Guard is a local dashboard for checking suspicious URLs and emails. It shows a risk score from 0 to 100 and explains which signals contributed to the result. The scanner calculates the score using rules. Groq can optionally explain the findings.

## Screenshots

### URL scanner

![Phish-Guard dashboard with the URL input and list of security checks](docs/screenshots/dashboard.png)

### Email scan results

The scanner scored this fictional email **75/100** and highlighted phrases that pressure the reader to act quickly.

![Email report showing a danger verdict and highlighted phrases including “urgent” and “within 24 hours”](docs/screenshots/email-report.png)

## Quick start

Install Node.js 18 or newer with npm, then run these commands in a terminal.

```sh
git clone https://github.com/therahulraj17/PHISHGAURD.git
cd PHISHGAURD
npm run setup
npm start
```

Open [localhost:3000](http://localhost:3000). The Express server hosts both the dashboard and the API. Press **Ctrl+C** to stop it. On Windows, use `npm.cmd` in place of `npm` if PowerShell blocks scripts.

For a first scan without contacting a website, select **Email Scan**, paste the following sample, and start the scan with **Ctrl+Enter**.

> Urgent update for the team. Please review the meeting notes within 24 hours.

The report should highlight the time pressure. A phrase can appear in legitimate mail too, so review the context before drawing a conclusion.

## What the scanner checks

| Input | Checks |
| --- | --- |
| URL | DNS resolution, TLS certificate information, redirects, HTTP headers and suspicious URL patterns |
| Email | Urgency, impersonation cues, sender information and up to five unique links, with live checks on the first three |

Scores are heuristic estimates. A low score cannot guarantee that a link or message is safe.

## Privacy and optional AI

The app works without an API key. To enable Groq explanations, copy [backend/.env.example](backend/.env.example) to `backend/.env` if that file does not already exist. Set `GROQ_API_KEY` to your [Groq API key](https://console.groq.com/keys) and restart the server. Leave it blank for rule-based explanations.

- URL checks contact the target site and may follow redirects. Email checks can also contact embedded links. Use only targets you have permission to check.
- With Groq enabled, the server sends scan findings and the submitted URL or an email excerpt of up to 500 characters to Groq. Findings can include extracted links.
- The server logs submitted URLs. Remove private information and access tokens before scanning. Keep this app on a trusted local machine.

## Development

| Command | Purpose |
| --- | --- |
| `npm run setup` | Install dependencies from the backend lockfile |
| `npm run dev` | Restart the server automatically when backend files change |
| `npm test` | Run offline tests for email scoring and rule-based explanations |
| `npm start` | Start the dashboard and API |

The [frontend](frontend/) uses HTML, CSS and vanilla JavaScript. The [Express server](backend/server.js) routes requests to the [scanner services](backend/services/).

| Endpoint | Request |
| --- | --- |
| `GET /health` | Check service status and version |
| `POST /scan-url` | `{"url":"https://example.com"}` |
| `POST /scan-email` | `{"emailContent":"The team meeting is scheduled for Monday."}` |

Send POST requests as JSON. Scan responses include a threat score, flagged keywords, an explanation, a scan ID and a timestamp.

## License

MIT
