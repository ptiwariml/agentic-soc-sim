import requests
import json
import os
from dotenv import load_dotenv
from openai import OpenAI
from .ocsf import OCSFEvent
from .engine import DetectionEngine, DetectionRule

# Load environment variables
load_dotenv()

class BaseAgent:
    def __init__(self, name, mcp_url="http://localhost:8000", api_key=None, vt_api_key=None):
        self.name = name
        self.mcp_url = mcp_url
        self.vt_api_key = vt_api_key or os.getenv("VIRUSTOTAL_API_KEY")
        
        self.api_key = api_key or os.getenv("DEEPSEEK_API_KEY")
        
        if self.api_key:
            self.client = OpenAI(
                api_key=self.api_key,
                base_url="https://api.deepseek.com"
            )
        else:
            self.client = None

    def log(self, message, callback=None):
        entry = f"[{self.name}] {message}"
        print(entry)
        if callback:
            callback(entry)
        return entry

    def get_tools(self, tool_names):
        """Fetches specific tools from MCP server."""
        try:
            response = requests.get(f"{self.mcp_url}/tools")
            if response.status_code == 200:
                all_tools = response.json()
                filtered = [t for t in all_tools if t['name'] in tool_names]
                formatted = []
                for t in filtered:
                    formatted.append({
                        "type": "function",
                        "function": {
                            "name": t["name"],
                            "description": t["description"],
                            "parameters": t["parameters"]
                        }
                    })
                return formatted
        except Exception as e:
            print(f"Error fetching tools: {e}")
            return []
        return []

    def call_tool(self, tool_name, arguments):
        try:
            # Inject VT key if available and relevant
            if tool_name == "check_ip_reputation" and self.vt_api_key:
                arguments["api_key"] = self.vt_api_key

            response = requests.post(
                f"{self.mcp_url}/execute",
                json={"tool_name": tool_name, "arguments": arguments}
            )
            if response.status_code == 200:
                return response.json()['result']
            else:
                return f"Error: {response.text}"
        except Exception as e:
            return f"Connection Error: {str(e)}"

    def run_loop(self, system_prompt, user_input, tools, callback, max_turns=5):
        if not self.client:
            return "Error: API Key not configured."

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_input}
        ]
        
        final_content = ""
        
        for _ in range(max_turns):
            try:
                response = self.client.chat.completions.create(
                    model="deepseek-chat",
                    messages=messages,
                    tools=tools if tools else None,
                    stream=False
                )
                message = response.choices[0].message
                messages.append(message)
                
                if message.content:
                    self.log(f"{message.content}", callback)
                    final_content += message.content + "\n"

                if message.tool_calls:
                    for tool_call in message.tool_calls:
                        func_name = tool_call.function.name
                        func_args = json.loads(tool_call.function.arguments)
                        self.log(f"Calling tool `{func_name}` params: {func_args}", callback)

                        result = self.call_tool(func_name, func_args)
                        self.log(f"Tool returned: {result}", callback)
                        
                        # Special handling for approval
                        if str(result).startswith("PENDING_APPROVAL"):
                             # Avoid double prefixing if the tool already returned the prefix
                             return result

                        messages.append({
                            "role": "tool",
                            "tool_call_id": tool_call.id,
                            "content": str(result)
                        })
                else:
                    return final_content
            except Exception as e:
                self.log(f"Error: {e}", callback)
                return str(e)
        return final_content

class TriageAgent(BaseAgent):
    def analyze(self, alert_data, callback):
        self.log("Analyzing alert credibility...", callback)
        prompt = """You are a SOC Triage Analyst.
Your task is to analyze security alerts and determine if they are false positives or suspicious events worth investigating.
Please analyze the IP, payload, and attack type.
If it is a false positive, explain the reason.
If it is a suspicious event, briefly explain the risk factors.
Only output the analysis results, do not call tools."""
        return self.run_loop(prompt, f"Alert data: {json.dumps(alert_data)}", [], callback, max_turns=1)

class ForensicAgent(BaseAgent):
    def investigate(self, alert_data, triage_notes, callback):
        self.log("Conducting forensic investigation...", callback)
        tools = self.get_tools(["check_ip_reputation", "analyze_payload", "graph_add_entity", "graph_add_relation", "graph_query"])

        prompt = """You are a SOC Forensic Investigator.
Your task is to deeply investigate suspicious alerts.
1. Use `check_ip_reputation` to check IPs.
2. Use `analyze_payload` to analyze attack payloads.
3. **Build a highly connected knowledge graph (core task):**
   - **Prefer `graph_add_relation`**: Do not call `graph_add_entity` alone unless the entity is completely isolated. `graph_add_relation` auto-creates nodes.
   - **Required relationships**:
     - Attack source -> Attack target: Use `analyze_payload` results as the relation name (e.g., `IP:1.2.3.4` --[SQL Injection]--> `Host:Web-Server`).
     - Ownership: `User` --[owns]--> `Host`.
     - Interaction: `Process` --[spawns]--> `Process`.
   - **No isolated nodes**: Ensure all entities in the graph are connected via edges.
4. Summarize your findings.
Please respond in English."""
        return self.run_loop(prompt, f"Alert data: {json.dumps(alert_data)}\nTriage notes: {triage_notes}", tools, callback, max_turns=8)

class CommanderAgent(BaseAgent):
    def decide(self, alert_data, forensic_report, callback):
        self.log("Formulating response decisions...", callback)
        tools = self.get_tools(["firewall_block_ip", "ask_human_approval"])

        prompt = """You are a SOC Incident Commander.
Based on the forensic report, decide whether to take action.

**Decision logic:**
1. If the threat is clear and urgent (e.g., C2 communication, lateral movement), prioritize using `firewall_block_ip` for automatic containment.
2. **Mandatory human approval scenarios**:
   - If critical assets are involved (e.g., databases, domain controllers).
   - If high-risk operations are needed (e.g., host isolation, domain-wide password reset).
   - If you are unsure whether to block.
   - **For demonstration purposes, try to trigger `ask_human_approval` at least once when handling high-severity alerts.**

Output the final report.
Please respond in English."""
        return self.run_loop(prompt, f"Alert data: {json.dumps(alert_data)}\nForensic report: {forensic_report}", tools, callback, max_turns=5)

class ReporterAgent(BaseAgent):
    def report(self, case_context, callback):
        self.log("Generating final case investigation report...", callback)

        prompt = """You are a SOC Reporter.
Your task is to write a structured Security Incident Investigation Report based on the entire case investigation (which may include multiple related alerts).
The report should include the following sections:
1. **Case Summary**: Briefly describe the entire attack chain (e.g., Phishing -> C2 -> Lateral Movement -> Data Exfiltration).
2. **Attack Timeline**: List key events in chronological order.
3. **Investigation Findings**: List key evidence (IPs, Payloads, related entities, affected assets).
4. **Response Actions**: What actions were taken (e.g., blocking, isolation).
5. **Improvement Recommendations**: Defense recommendations for this type of APT attack.

Please use Markdown format, professional and concise language."""

        context = f"Case investigation records:\n{json.dumps(case_context, indent=2, ensure_ascii=False)}"
        return self.run_loop(prompt, context, [], callback, max_turns=1)

class PurpleTeamAgent(BaseAgent):
    def generate_telemetry(self, scenario_description, callback):
        self.log("Generating OCSF telemetry data (including normal background noise)...", callback)

        prompt = """You are a Purple Team Engineer.
Your task is to generate raw telemetry logs conforming to the OCSF (Open Cybersecurity Schema Framework) standard based on the attack scenario.

**Requirements:**
1. **Mixed data**: Generate 15-20 log entries. 3-5 should be the malicious attack behaviors described in the scenario, the rest must be the user's **normal daily activities** (e.g., web browsing, background services, file operations) to simulate a realistic noise environment.
2. **Time continuity**: Log timestamps must be continuous, with attack behaviors interspersed among normal activities.
3. **Strict format**: Must return a JSON list where each element is an OCSF Event object.

**OCSF Key Field Reference:**
- class_uid: 1007 (Process Activity), 4001 (Network Activity), 1001 (File Activity)
- activity_id: 1 (Create/Connect), 2 (Read/Listen)
- src_endpoint: {ip, hostname}
- process: {name, cmd_line, user} (Ensure cmd_line is populated for suspicious processes)

**Output format:**
Only output the JSON list, do not include Markdown markers.
"""
        if not self.client:
            return []

        try:
            response = self.client.chat.completions.create(
                model="deepseek-chat",
                messages=[
                    {"role": "system", "content": prompt},
                    {"role": "user", "content": f"Attack scenario: {scenario_description}"}
                ],
                stream=False
            )
            content = response.choices[0].message.content
            # Clean up markdown
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0]
            elif "```" in content:
                content = content.split("```")[1].split("```")[0]
            
            data = json.loads(content.strip())
            events = []
            for item in data:
                try:
                    events.append(OCSFEvent(**item))
                except Exception as e:
                    self.log(f"[Warning] Skipping invalid event: {e} | Data: {json.dumps(item)}", callback)
            
            if not events:
                self.log(f"[Error] No valid events generated. Raw content: {content[:500]}...", callback)

            self.log(f"Generated {len(events)} telemetry logs.", callback)
            return events
        except Exception as e:
            self.log(f"Telemetry generation failed: {e}", callback)
            return []

class DetectionEngineerAgent(BaseAgent):
    def develop_rules(self, telemetry_sample, scenario_description, callback):
        self.log("Analyzing telemetry data and developing detection rules...", callback)

        prompt = """You are a Detection Engineer.
Your task is to analyze the provided OCSF telemetry data, identify malicious behavior, and write detection rules.

**Input:**
1. Attack scenario description.
2. A batch of raw OCSF-format logs (including noise).

**Tasks:**
1. Identify malicious logs matching the scenario.
2. Write 1-3 detection rules to capture these behaviors.
3. Rule format must be JSON with simple matching logic.

**Rule logic format (Python Dict style):**
{
    "class_uid": 1007,
    "conditions": {
        "process.name": "cmd.exe",
        "process.cmd_line__contains": "/c powershell"
    }
}
Supported operator suffixes: __contains, __endswith, __startswith. No suffix means exact match.

**Output format:**
Return a JSON list containing multiple rule objects.
Each rule object contains: id, title, description, severity, logic.
Only output JSON.
"""
        if not self.client:
            return []

        # Convert telemetry to simplified JSON for LLM to save tokens
        # Use model_dump instead of dict for Pydantic v2 compatibility if needed, but dict() works for v1
        try:
            telemetry_json = json.dumps([e.dict(exclude_none=True) for e in telemetry_sample], indent=2)
        except:
             # Fallback for Pydantic v2
             telemetry_json = json.dumps([e.model_dump(exclude_none=True) for e in telemetry_sample], indent=2)

        try:
            response = self.client.chat.completions.create(
                model="deepseek-chat",
                messages=[
                    {"role": "system", "content": prompt},
                    {"role": "user", "content": f"Scenario: {scenario_description}\n\nTelemetry data sample:\n{telemetry_json}"}
                ],
                stream=False
            )
            content = response.choices[0].message.content
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0]
            elif "```" in content:
                content = content.split("```")[1].split("```")[0]
                
            data = json.loads(content.strip())
            rules = []
            for item in data:
                rules.append(DetectionRule(**item))
            
            self.log(f"Developed {len(rules)} detection rules.", callback)
            return rules
        except Exception as e:
            self.log(f"Rule development failed: {e}", callback)
            return []



class Agent:
    """Orchestrator Agent that manages the multi-agent workflow."""
    def __init__(self, deepseek_api_key=None, virustotal_api_key=None):
        self.triage = TriageAgent("Triage", api_key=deepseek_api_key, vt_api_key=virustotal_api_key)
        self.forensic = ForensicAgent("Forensics", api_key=deepseek_api_key, vt_api_key=virustotal_api_key)
        self.commander = CommanderAgent("Commander", api_key=deepseek_api_key, vt_api_key=virustotal_api_key)
        self.reporter = ReporterAgent("Reporter", api_key=deepseek_api_key, vt_api_key=virustotal_api_key)
        
        # New Agents
        self.purple = PurpleTeamAgent("PurpleTeam", api_key=deepseek_api_key)
        self.detection_eng = DetectionEngineerAgent("DetectionEng", api_key=deepseek_api_key)
        self.engine = DetectionEngine()
        
        self.history = []
        self.case_context = []

    def run_purple_step1_gen_data(self, scenario_text, stream_callback=None):
        """Step 1: Generate Telemetry"""
        self.history = []
        def cb(msg):
            self.history.append(msg)
            if stream_callback: stream_callback(msg)
            
        cb(f"[System] Starting Purple Team Exercise Step 1: Generating telemetry data...")
        cb(f"[PurpleTeam] Parsing attack scenario: {scenario_text[:50]}...")
        cb(f"[PurpleTeam] Building OCSF telemetry model (mixing normal and attack traffic)...")
        telemetry = self.purple.generate_telemetry(scenario_text, cb)
        cb(f"[PurpleTeam] Data generation complete, ready for ingestion.")
        return telemetry

    def run_purple_step2_dev_rules(self, telemetry, scenario_text, stream_callback=None):
        """Step 2: Develop Rules"""
        self.history = []
        def cb(msg):
            self.history.append(msg)
            if stream_callback: stream_callback(msg)
            
        cb(f"[System] Starting Purple Team Exercise Step 2: Developing detection rules...")
        cb(f"[DetectionEng] Reading {len(telemetry)} telemetry logs from data warehouse...")
        cb(f"[DetectionEng] Analyzing attack signatures and writing Sigma/JSON rules...")
        rules = self.detection_eng.develop_rules(telemetry, scenario_text, cb)
        cb(f"[DetectionEng] Rule development complete, ready for deployment.")
        return rules

    def run_purple_step3_engine_scan(self, rules, telemetry, stream_callback=None):
        """Step 3: Engine Scan"""
        self.history = []
        def cb(msg):
            self.history.append(msg)
            if stream_callback: stream_callback(msg)
            
        cb(f"[System] Starting Purple Team Exercise Step 3: Rule engine scan...")
        cb(f"[Engine] Initializing detection engine, loading {len(rules)} new rules...")
        cb(f"[Engine] Starting replay of {len(telemetry)} historical telemetry records...")
        self.engine.load_rules(rules)
        alerts = self.engine.evaluate(telemetry)
        cb(f"[Engine] Scan complete, generated {len(alerts)} high-severity alerts.")
        return alerts

    def run_purple_prep(self, scenario_text, stream_callback=None):
        """
        Runs the Purple Team & Detection Engineering phase.
        Returns a list of alerts to be processed by the SOC.
        """
        self.history = []
        def cb(msg):
            self.history.append(msg)
            if stream_callback: stream_callback(msg)

        cb(f"[System] Starting Purple Team Loop...")
        
        # 1. Purple Team: Generate Telemetry
        telemetry = self.purple.generate_telemetry(scenario_text, cb)
        if not telemetry:
            cb("[System] Telemetry generation failed, process terminated.")
            return [], []

        # 2. Detection Engineer: Develop Rules
        rules = self.detection_eng.develop_rules(telemetry, scenario_text, cb)
        if not rules:
            cb("[System] Rule development failed, process terminated.")
            return [], []
            
        # 3. Engine: Load Rules & Detect
        cb(f"[Engine] Loading {len(rules)} detection rules and replaying telemetry data...")
        self.engine.load_rules(rules)
        alerts = self.engine.evaluate(telemetry)
        cb(f"[Engine] Generated {len(alerts)} alerts.")
        
        if not alerts:
            cb("[System] No alerts triggered, exercise ended (false negative).")
            return [], telemetry

        return alerts, telemetry

    def run_purple_loop(self, scenario_text, stream_callback=None):
        # Deprecated in favor of run_purple_prep + standard loop
        pass

    def think(self, alert_data, stream_callback=None, skip_report=False):
        self.history = []
        
        def cb(msg):
            self.history.append(msg)
            if stream_callback: stream_callback(msg)

        cb(f"[System] Starting multi-agent collaborative workflow...")

        # 1. Triage Phase
        triage_result = self.triage.analyze(alert_data, cb)
        if "误报" in triage_result or "False Positive" in triage_result:
            cb("[System] Alert determined as false positive, process ended.")
            return "Closed (False Positive)", self.history, None

        # 2. Forensic Phase
        forensic_report = self.forensic.investigate(alert_data, triage_result, cb)

        # 3. Commander Phase
        final_decision = self.commander.decide(alert_data, forensic_report, cb)
        
        # Store context for the case (Store BEFORE returning for approval)
        self.case_context.append({
            "alert": alert_data,
            "triage": triage_result,
            "forensic": forensic_report,
            "decision": final_decision
        })

        approval_request = None
        if "PENDING_APPROVAL" in final_decision:
             cb("[System] ⚠️ Human approval request received. Added to pending queue, Agent continues execution...")
             approval_request = final_decision

        # 4. Reporting Phase (Optional)
        final_report = None
        if not skip_report:
            final_report = self.reporter.report(self.case_context, cb)
        
        status = "Incident Closed"
        if approval_request:
            status = f"PENDING_APPROVAL_ASYNC: {approval_request}"
            
        return status, self.history, final_report

    def generate_case_report(self, stream_callback=None):
        """Generates a report for the accumulated case context."""
        def cb(msg):
            if stream_callback: stream_callback(msg)
            
        return self.reporter.report(self.case_context, cb)
