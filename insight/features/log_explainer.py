import os
import re
from google import genai
from typing import List, Dict

class LogExplainer:
    """
    Agent responsible for translating technical security logs into 
    human-readable 'Easy Language' for SOC analysts using Gemini AI.
    """
    
    def __init__(self):
        # Configure Gemini API from the environment (GEMINI_API_KEY or GOOGLE_API_KEY).
        # Without a key, explanations use the rule-based fallback below.
        self.api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        self.client = genai.Client(api_key=self.api_key) if self.api_key else None
        if self.client is None:
            print("[AI Agent] No GEMINI_API_KEY set; using rule-based explanations.")
        
        # Fallback patterns
        self.rules = [
            {
                "id": "priv_esc_sudo",
                "pattern": r"sudo\[\d+\]: pam_unix\(sudo:session\): session opened for user root\(uid=0\) by (\w+)",
                "template": "Critical privilege escalation: user '{0}' successfully gained root access via sudo."
            },
            {
                "id": "nmap_scan",
                "pattern": r"nmap",
                "template": "Security alert: Active network reconnaissance (nmap) detected on the system."
            },
            {
                "id": "chmod_shadow",
                "pattern": r"chmod.*777.*/etc/shadow",
                "template": "CRITICAL: Attempt to make the system password file (/etc/shadow) world-writable."
            },
            {
                "id": "chmod_generic",
                "pattern": r"chmod\s+777",
                "template": "Dangerous permission change: User made a file world-writable (chmod 777)."
            }
        ]

    def explain(self, raw_log: str) -> str:
        """
        Analyzes a raw log string and returns a human-readable explanation via Gemini.
        """
        import concurrent.futures
        print(f"[AI Agent] Explaining: {raw_log[:100]}...")
        try:
            if self.client is None:
                raise LookupError("no API key")
            prompt = (
                "Role: Security Analyst. Task: Translate this technical log into a short, "
                "one-sentence human-readable explanation. Focus on 'who did what'. "
                "Keep it under 15 words.\n\n"
                f"Log: {raw_log}"
            )
            
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(
                    self.client.models.generate_content,
                    model='gemini-2.0-flash',
                    contents=prompt
                )
                response = future.result(timeout=3.0)
                
            if response.text:
                res = response.text.strip().replace('"', '')
                print(f"[AI Agent] Result: {res}")
                return res
        except concurrent.futures.TimeoutError:
            print("[AI Agent] Gemini API Error: Timeout (likely hanging on 429 retry).")
        except LookupError:
            pass
        except Exception as e:
            error_msg = str(e)
            print(f"[AI Agent] Gemini API Error: {error_msg}")
            if "429" in error_msg:
                print("[AI Agent] Rate limit (429) hit. Waiting for quota...")
            elif "404" in error_msg:
                print(f"[AI Agent] Model not found (404): {error_msg}")
            
        # Rule Fallback (Crucial for 429/404 handling)
        for rule in self.rules:
            match = re.search(rule["pattern"], raw_log)
            if match:
                return rule["template"].format(*match.groups())
        
        # Generic Cleaning Fallback
        cleaned = re.sub(r"^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+[\w-]+\s+[\w\[\]\d\(\)\:]+\s*", "", raw_log)
        if len(cleaned) < len(raw_log) and cleaned:
            return f"System activity: {cleaned[:50]}..."
        
        return raw_log

    def explain_bulk(self, raw_logs: List[str]) -> List[str]:
        """ Batch process logs for better performance """
        return [self.explain(log) for log in raw_logs]

# Singleton instance
explainer_agent = LogExplainer()
