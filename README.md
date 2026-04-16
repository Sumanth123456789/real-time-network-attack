# ⬡ Real-time Network Attack Detection System — AI-Based Real-Time Network Attack Detection & Auto-Response System

> A production-ready cybersecurity platform that captures live network traffic, classifies it using a Random Forest ML model trained on NSL-KDD, automatically blocks attacker IPs, sends email alerts, and provides a stunning React dashboard with an AI chatbot.

---

## 🏗 Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                         REACT DASHBOARD                         │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────┐  │
│  │Live Graph│ │Attack Log│ │Blocked IP│ │Event Logs│ │AI Chat│  │
│  └────┬─────┘ └────┬─────┘ └────┬─────┘ └────┬─────┘ └──┬───┘  │
│       └─────────────┴─────────┬──┴────────────┴──────────┘      │
│                       REST API / SSE                             │
└──────────────────────────┬───────────────────────────────────────┘
                           │  HTTP (port 3000 → proxy → 5000)
┌──────────────────────────┴───────────────────────────────────────┐
│                        FLASK BACKEND                             │
│  ┌─────────────┐  ┌─────────────┐  ┌──────────────────────────┐ │
│  │ Packet      │  │ AI Predictor│  │ Feature Extractor        │ │
│  │ Capture     │──│ (RF Model)  │──│ (NSL-KDD features)       │ │
│  │ (Scapy)     │  │             │  │                          │ │
│  └──────┬──────┘  └──────┬──────┘  └──────────────────────────┘ │
│         │                │                                       │
│  ┌──────▼──────┐  ┌──────▼──────┐  ┌──────────────┐             │
│  │ Firewall    │  │ Alert System│  │ AI Chatbot   │             │
│  │ (iptables / │  │ (SMTP Email)│  │ (OpenAI API) │             │
│  │  netsh)     │  │             │  │              │             │
│  └─────────────┘  └─────────────┘  └──────────────┘             │
└──────────────────────────────────────────────────────────────────┘
```

---

## 📂 Folder Structure

```
real-time network attack/
├── backend/
│   ├── app.py                 # Flask server + all REST APIs + SSE
│   ├── config.py              # Central configuration
│   ├── logger.py              # Event + attack logging
│   ├── feature_extractor.py   # Packet → ML feature vector
│   ├── predictor.py           # AI prediction pipeline + heuristic fallback
│   ├── packet_capture.py      # Scapy capture + demo simulation mode
│   ├── firewall.py            # iptables / netsh IP blocking
│   ├── alert_system.py        # SMTP email alerts
│   ├── chatbot.py             # OpenAI security chatbot
│   ├── requirements.txt       # Python dependencies
│   ├── model/
│   │   ├── train_model.py     # NSL-KDD preprocessing + Random Forest training
│   │   ├── data/              # Place KDDTrain+.txt here
│   │   ├── rf_model.pkl       # Trained model (generated)
│   │   ├── scaler.pkl         # Feature scaler (generated)
│   │   └── label_encoder.pkl  # Label encoder (generated)
│   └── logs/
│       ├── events.log         # General event log
│       ├── attacks.json       # Persisted attack records
│       └── blocked_ips.json   # Persisted blocked IP list
│
├── frontend/
│   ├── package.json
│   ├── public/index.html
│   └── src/
│       ├── index.js           # React entry point
│       ├── index.css          # Full dark cybersecurity design system
│       ├── App.js             # Main app with sidebar navigation
│       ├── api.js             # API service layer
│       └── components/
│           ├── Dashboard.js   # Stats, charts (Area, Pie, Bar)
│           ├── TrafficTable.js# Live packet stream table
│           ├── AttackLog.js   # Full attack history
│           ├── BlockedIPs.js  # Blocked IP management
│           ├── ChatBot.js     # AI security chatbot
│           └── LogViewer.js   # Real-time event log
│
└── README.md
```

---

## 🚀 Quick Start (Local Setup)

### Prerequisites
- Python 3.10+
- Node.js 18+
- (Optional) Npcap/WinPcap for live packet capture on Windows

### Step 1: Train the AI Model (optional — works without it using heuristic mode)

```bash
cd backend
pip install -r requirements.txt

# Option A: With real NSL-KDD dataset
# Download from https://www.unb.ca/cic/datasets/nsl.html
# Place KDDTrain+.txt and KDDTest+.txt in backend/model/data/
python model/train_model.py

# Option B: Without dataset (uses synthetic data for demo)
python model/train_model.py
```

### Step 2: Start the Backend

```bash
cd backend
python app.py
# Flask server starts on http://localhost:5000
```

### Step 3: Start the Frontend

```bash
cd frontend
npm install
npm start
# React dev server starts on http://localhost:3000
```

### Step 4: Start Capture

Click **"Start Capture"** in the sidebar (starts **Demo Mode** by default — no Scapy/admin needed).

---

## ⚙️ Configuration (`backend/config.py`)

| Setting | Description |
|---------|-------------|
| `SMTP_USER / SMTP_PASSWORD` | Gmail app password for email alerts |
| `ALERT_RECEIVER` | Email to receive attack alerts |
| `OPENAI_API_KEY` | For the AI chatbot (GPT-4o-mini) |
| `FIREWALL_ENABLED` | Enable/disable auto IP blocking |
| `CAPTURE_INTERFACE` | Network interface (None = auto-detect) |

---

## 📊 API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/status` | System status + packet/attack counts |
| GET | `/api/traffic?limit=50` | Recent captured packets |
| GET | `/api/attacks?limit=100` | Full attack log |
| GET | `/api/stats` | Attack type counts for charts |
| GET | `/api/severity` | Current threat level (NONE/LOW/MEDIUM/HIGH) |
| GET | `/api/blocked` | List of blocked IPs |
| POST | `/api/block` | Block an IP `{"ip":"x.x.x.x"}` |
| POST | `/api/unblock` | Unblock an IP |
| POST | `/api/capture/start` | Start capture `{"mode":"demo"|"live"}` |
| POST | `/api/capture/stop` | Stop capture |
| GET | `/api/logs` | Recent event logs |
| POST | `/api/chat` | Send chatbot message |
| GET | `/api/stream` | SSE real-time event stream |

---

## 🧠 AI Model Details

- **Algorithm:** Random Forest (150 trees, balanced class weights)
- **Dataset:** NSL-KDD (125,973 train / 22,544 test records)
- **Classes:** Normal, DDoS, Probe, R2L, U2R
- **Preprocessing:** Label encoding (protocol, service, flag) + StandardScaler
- **Fallback:** When no model file exists, a rule-based heuristic predictor activates

---

## 🔮 Future Attack Prediction

The system tracks attack frequency in a rolling time window and calculates threat severity:
- **LOW:** 1-4 attacks per minute
- **MEDIUM:** 5-14 attacks per minute  
- **HIGH:** 15+ attacks per minute

---

## ☁️ Cloud Deployment (Optional)

1. **Backend:** Deploy to AWS EC2, GCP, or Heroku with `gunicorn app:app`
2. **Frontend:** Build with `npm run build`, serve from Flask or deploy to Vercel/Netlify
3. **Environment Variables:** Set `SMTP_USER`, `SMTP_PASSWORD`, `OPENAI_API_KEY` as env vars

---

## 📜 License

MIT License — built for educational and hackathon purposes.
This is my updated project
