# Canary Token Generator & Dashboard 🚨🕸️

A custom Canary Token management platform and telemetry interception server written in Python. It allows security teams to generate trackable dummy assets (Web links, Microsoft Word tracking links, and decoy AWS credentials) to detect network breaches. 

When an intruder accesses a canary token, the server captures their IP address, browser/system footprint, ISP network metadata, parses their physical location, and immediately logs the alert to a dark-mode stats dashboard and optionally forwards it to active webhooks (Slack/Discord/Telegram).

---

## 🛠️ Features
- **Canary Builders:** Effortlessly generate HTTP Link trackers, MS Word pixel links, and decoy AWS Access Keys.
- **Intruder Fingerprinting:** Captures source IP, raw request headers, and system user-agent signatures.
- **Dynamic GeoIP Lookup:** Resolves IP addresses in real-time to obtain the intruder's City, Country, and Internet Service Provider (ISP).
- **Stealth Trackers:** HTTP trackers automatically respond with transparent 1x1 GIF images and cache-busting headers to prevent detection.
- **AWS STS Emulation:** Includes a mock AWS Security Token Service (STS) endpoint that returns realistic Access Denied XML errors to CLI scanners, logging their credentials-testing actions.
- **Alert Webhooks:** Dispatches instant markdown notification warnings to Slack, Discord, or Telegram endpoints.
- **Premium Glassmorphic Dashboard:** Displays active assets, breach count metrics, charts of attack distribution (Chart.js), and a scrollable log terminal.

---

## 📐 Architecture
```mermaid
graph TD
    Attacker[Intruder / Scanner] -->|1. Opens Tracking Link / Files| Server[Canary Flask Server]
    Attacker -->|2. Queries Stolen AWS Keys| Server
    
    Server -->|3. Get Location| GeoIP[GeoIP API: ip-api.com]
    GeoIP -->|ISP & City metadata| Server
    
    Server -->|4. Log Hit| DB[(SQLite Database: canary.db)]
    Server -->|5. Fire Webhook Alert| Webhooks[User Webhooks: Slack / Telegram]
    
    User[Security Team] -->|Accesses Control Panel| UI[Dashboard UI: templates/index.html]
    UI -->|Queries Analytics| DB
```

---

## 🚀 Quick Start

### 1. Installation
Clone the repository and set up a virtual environment:
```bash
# Navigate to canary directory
cd canary-tokens

# Create and activate virtual environment
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Run the Canary Server
Launch the application (runs on port `5001` to avoid conflicting with honeypot servers):
```bash
python server.py
```

### 3. Open the Management Dashboard
Open your web browser and navigate to:
👉 [http://localhost:5001](http://localhost:5001)

---

## 🧪 Simulation Examples (Testing)

### Scenario 1: HTTP Tracking Link
1. Go to the dashboard, enter a name (e.g., "Decoy API Wiki Page"), select **HTTP URL**, and click **Build Canary Asset**.
2. Copy the generated URL (e.g., `http://localhost:5001/t/a1b2c3d4`).
3. Paste that link in an internal document or query it from your command line:
   ```bash
   curl http://localhost:5001/t/a1b2c3d4
   ```
4. Observe the console output and refresh the dashboard. The breach counts, charts, and detailed log will instantly update with your IP, User Agent, and location!

### Scenario 2: Decoy AWS Keys
1. Create a new token under type **Mock AWS Access Key ID**.
2. Copy the resulting key configuration:
   ```ini
   [default]
   aws_access_key_id = AKIAXXXXXXXXXXXXXXXX
   aws_secret_access_key = XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX
   ```
3. Put these keys in a honeypot credentials file (e.g., `~/.aws/credentials`) on a laptop.
4. If an attacker gains access to the system, they will likely run standard AWS discovery commands:
   ```bash
   # Attacker attempts credential verification pointing to your mock endpoint
   curl -X POST -d "Action=GetCallerIdentity" http://localhost:5001/sts/a1b2c3d4
   ```
5. The attacker gets a standard AWS STS "SignatureDoesNotMatch" 403 error, but their intrusion attempt is immediately logged.

---

## 🧪 Automated Tests
Run the test suite to verify routing mechanics and database handlers:
```bash
python -m unittest discover -s tests
```

---

## 📁 Repository Layout
- `templates/`
  - `index.html` - Premium HTML dashboard frontend page with Chart.js configurations.
- `db.py` - SQLite helper scripts containing schemas and metrics aggregations.
- `server.py` - Flask controller running tracking webhooks, mock STS endpoints, and GeoIP hooks.
- `requirements.txt` - Python module dependencies.
- `tests/` - Unit tests directory.
