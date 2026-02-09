# Agentic SOC Simulator - Local Setup

## Prerequisites

- Conda (Anaconda/Miniconda)
- DeepSeek API key (required)
- VirusTotal API key (optional, for real IP reputation checks)

## Quick Start

```bash
# 1. Activate the conda environment
conda activate ag_soc

# 2. Source API keys
source ~/keys.fish

# 3. Create .env (if not using keys.fish for these)
cp .env.example .env
# Edit .env with your DEEPSEEK_API_KEY (and optionally VIRUSTOTAL_API_KEY)

# 4. Start the MCP server (terminal 1)
python mcp_server/main.py
# → http://localhost:8000

# 5. Start the Streamlit UI (terminal 2)
conda activate ag_soc
source ~/keys.fish
streamlit run app/main.py
# → http://localhost:8501
```

## Environment Details

| Item | Value |
|------|-------|
| Conda env | `ag_soc` |
| Python | 3.12.12 |
| MCP server | `http://localhost:8000` (FastAPI + uvicorn) |
| Streamlit UI | `http://localhost:8501` |

## What It Does

Multi-agent SOC simulation powered by DeepSeek LLM:

1. **Purple Team Agent** - Generates synthetic OCSF telemetry from attack scenarios
2. **Detection Engineer Agent** - Develops detection rules from telemetry
3. **Detection Engine** - Matches rules against events, produces alerts
4. **Triage Agent** - Assesses alert credibility
5. **Forensic Agent** - Deep investigation using MCP tools (IP reputation, payload analysis, knowledge graph)
6. **Commander Agent** - Response decisions (firewall blocking, human approval)
7. **Reporter Agent** - Generates incident reports

## Safety Notes

- MCP server binds to `127.0.0.1` only (localhost, not exposed to network)
- Streamlit binds to `127.0.0.1` only (via `.streamlit/config.toml`)
- Streamlit telemetry/analytics disabled (`gatherUsageStats = false`)
- API keys loaded from environment variables / `.env` file
- All firewall actions are simulated (no real network changes)
- Knowledge graph persists to `knowledge_graph.json` (gitignored)

## Upstream

Forked from: https://github.com/SafelineMan/Agentic-SOC-Simulation
