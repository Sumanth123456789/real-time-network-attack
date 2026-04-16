"""
chatbot_local.py — Local self-contained security chatbot for the Real-time Network Attack Detection System.
Uses rule-based logic and an expert knowledge base instead of OpenAI.
"""

import random
from logger import log_event, get_attack_log

# Expert knowledge base about network attacks and general security
ATTACK_KNOWLEDGE = {
    "ddos": {
        "name": "Distributed Denial of Service (DDoS)",
        "explanation": "A DDoS attack attempts to make an online service unavailable by overwhelming it with traffic from multiple sources, such as a botnet.",
        "danger": "Causes total downtime, loss of revenue, and can be used as a distraction for other sneaky attacks.",
        "prevention": "Use rate limiting, traffic scrubbing (like Cloudflare), and robust firewall rules.",
        "actions": "Identify the source IPs and block them using our 'Block' feature. Enable CDN-level protection if applicable."
    },
    "probe": {
        "name": "Probing / Port Scanning",
        "explanation": "An attacker probes a server or network to find open ports and running services that might be vulnerable. It's like checking which doors are unlocked.",
        "danger": "This is the information gathering stage. It leads to more targeted and dangerous exploits.",
        "prevention": "Disable unused services, use a firewall to hide ports (Stealth Mode), and implement IDS alerts.",
        "actions": "Block the scanning IP immediately. Audit your exposed services and close unnecessary ports."
    },
    "r2l": {
        "name": "Remote-to-Local (R2L)",
        "explanation": "An attacker from outside the network attempts to gain local access to a machine as a user (e.g., via password guessing).",
        "danger": "Leads to unauthorized access, data theft, and further internal movement (pivoting).",
        "prevention": "Use strong unique passwords, Multi-Factor Authentication (MFA), and secure SSH (disable root login).",
        "actions": "Revoke compromised user sessions. Reset all passwords. Review system logs for unauthorized 'sudo' attempts."
    },
    "u2r": {
        "name": "User-to-Root (U2R)",
        "explanation": "An attacker with normal user access attempts to gain root or administrator privileges, often using a kernel exploit.",
        "danger": "Total system compromise. The attacker has full control over the machine, including logs and files.",
        "prevention": "Regularly patch 'privilege escalation' vulnerabilities. Use the Least Privilege Principle.",
        "actions": "Isolate the compromised machine. Reinstall or audit the OS from a clean state. Patch kernel vulnerabilities."
    },
    "sqli": {
        "name": "SQL Injection",
        "explanation": "Injecting malicious SQL code into input fields to manipulate the database.",
        "danger": "Data breaches, deletion of database records, and account takeover.",
        "prevention": "Use prepared statements (parameterized queries) and input validation.",
        "actions": "Sanitize all user inputs and audit your web application code."
    },
    "brute": {
        "name": "Brute Force Attack",
        "explanation": "Repeatedly trying different passwords or keys until the correct one is found.",
        "danger": "Unauthorized account access and credential theft.",
        "prevention": "Account lockout policies, rate limiting, and complex password requirements.",
        "actions": "Implement temporary IP bans for high-frequency failed logins."
    },
    "firewall": {
        "name": "Firewall",
        "explanation": "A security system that monitors and controls incoming and outgoing network traffic based on predetermined security rules.",
        "danger": "Misconfigured firewalls can leave ports open or block legitimate traffic.",
        "prevention": "Follow the 'deny-all' by default principle.",
        "actions": "Audit your rules regularly and keep the firmware updated."
    }
}

# FAQ knowledge for general queries
FAQ_KNOWLEDGE = {
    "network security": "Network security consists of policies and practices used to prevent and monitor unauthorized access, misuse, or denial of a computer network. It involves both hardware and software technologies.",
    "botnet": "A botnet is a collection of internet-connected devices (PCs, servers, IoT) infected with malware that allows an attacker to control them as a group, often for DDoS attacks.",
    "phishing": "Phishing is a deceptive attempt to obtain sensitive information (usernames, passwords) by masquerading as a trustworthy entity in electronic communications.",
    "ransomware": "Ransomware is a type of malware that encrypts a victim's files. The attacker then demands a ransom from the victim to restore access to the data.",
    "zero trust": "Zero Trust is a security framework requiring all users, whether in or out of the network, to be authenticated, authorized, and continuously validated before being granted access.",
    "encryption": "Encryption is the process of encoding information so that only authorized parties can access it. It converts readable data (plaintext) into an unreadable format (ciphertext).",
    "ports": "Network ports are starting and ending points of network connections. They are identified by numbers (e.g., 80 for HTTP, 443 for HTTPS) and help direct traffic to specific services.",
}

SYSTEM_HEURISTICS = [
    {"keywords": ["status", "how is it", "health", "current", "monitoring"], "intent": "status"},
    {"keywords": ["help", "what can you do", "commands", "guide"], "intent": "help"},
    {"keywords": ["block", "ban", "wall", "stop", "firewall"], "intent": "block_advice"},
    {"keywords": ["explain", "what is", "about", "meaning", "define", "tell me"], "intent": "explain_attack"},
    {"keywords": ["mitigate", "prevent", "defence", "defense", "secure", "protect", "fix"], "intent": "mitigation"},
    {"keywords": ["hello", "hi", "hey", "good morning", "good evening"], "intent": "greeting"},
    {"keywords": ["who are you", "what are you", "creator", "identity"], "intent": "whoami"},
    {"keywords": ["best practice", "security팁", "tips", "advice", "how to secure"], "intent": "general_advice"}
]

def get_recent_attack_info():
    attacks = get_attack_log()
    if not attacks:
        return None
    return attacks[-1]

def chat(user_message: str, conversation_history: list = None) -> dict:
    """
    Process user messages locally using keywords and a knowledge base.
    """
    msg = user_message.lower()
    recent = get_recent_attack_info()
    
    # Identify Intent
    intent = "unknown"
    for h in SYSTEM_HEURISTICS:
        if any(kw in msg for kw in h["keywords"]):
            intent = h["intent"]
            break

    # Check for specific attack names in common queries
    target_attack_key = None
    for key in ATTACK_KNOWLEDGE.keys():
        if key in msg:
            target_attack_key = key
            break

    # Check for general FAQ matches
    faq_match = None
    for key, answer in FAQ_KNOWLEDGE.items():
        if key in msg:
            faq_match = answer
            break
    
    # Logical response generation
    reply = ""

    if faq_match:
        reply = faq_match
    
    elif intent == "greeting":
        reply = "Hello! I am your **Security AI Assistant**. I'm here to help you monitor this network and understand any threats we detect. How can I help you right now?"
    
    elif intent == "whoami":
        reply = "I am an **Expert Security Chatbot** integrated into this Real-time Network Attack Detection System. I analyze traffic, explain alerts, and provide mitigation strategies for various cyber threats."

    elif intent == "status":
        from packet_capture import get_capture_stats
        stats = get_capture_stats()
        total = stats.get("total_packets", 0)
        atk   = stats.get("attack_packets", 0)
        
        if recent:
            reply = (f"**Current System Status:** Active monitoring in progress.\n\n"
                     f"- **Total traffic analyzed:** {total} packets\n"
                     f"- **Attacks detected:** {atk}\n"
                     f"- **Latest Alert:** A **{recent['attack_type']}** from IP `{recent['src_ip']}` detected at {recent['timestamp']}.\n"
                     f"The current threat level is determined by the frequency of these events.")
        else:
            reply = f"The system is currently running and monitoring traffic. So far, I've analyzed **{total}** packets and have found **no malicious activity**. Your network appears secure."

    elif intent == "explain_attack":
        if target_attack_key:
            info = ATTACK_KNOWLEDGE[target_attack_key]
            reply = f"### {info['name']}\n\n**Description:** {info['explanation']}\n\n**Why it's dangerous:** {info['danger']}"
        elif recent:
            attack_type = recent['attack_type'].lower()
            key = next((k for k in ATTACK_KNOWLEDGE.keys() if k in attack_type), None)
            if key:
                info = ATTACK_KNOWLEDGE[key]
                reply = f"The most recent alert was a **{info['name']}**. {info['explanation']} It's dangerous because {info['danger']}"
            else:
                reply = f"I detected a **{recent['attack_type']}** attack. This is an attempt to compromise network stability or access unauthorized resources. You should investigate IP `{recent['src_ip']}`."
        else:
            types_list = ", ".join([v['name'] for v in ATTACK_KNOWLEDGE.values()])
            reply = f"I can explain various attack types! Just ask about: {types_list}. Which one are you interested in?"

    elif intent == "mitigation":
        if target_attack_key:
            info = ATTACK_KNOWLEDGE[target_attack_key]
            reply = f"### Mitigation for {info['name']}\n\n- **Prevention:** {info['prevention']}\n- **Recommended Action:** {info['actions']}"
        elif recent:
            attack_type = recent['attack_type'].lower()
            key = next((k for k in ATTACK_KNOWLEDGE.keys() if k in attack_type), None)
            if key:
                info = ATTACK_KNOWLEDGE[key]
                reply = f"For the detected **{info['name']}**, here is what you should do:\n\n1. **{info['actions']}**\n2. **Prevention:** {info['prevention']}"
            else:
                reply = f"For the current threat from `{recent['src_ip']}`, I recommend blocking the IP immediately and reviewing your ingress traffic logs for similar patterns."
        else:
            reply = "To secure your network, follow these best practices:\n1. Keep all systems patched and updated.\n2. Use a 'Deny-All' firewall policy.\n3. Enable Multi-Factor Authentication (MFA).\n4. monitor for unusual traffic spikes regularly."

    elif intent == "block_advice":
        reply = "Our system has an automated firewall. You can manually block any suspicious IP from the **'Attack Logs'** or **'Traffic Table'** by clicking the **'Block IP'** button. This will prevent any further communication from that source."

    elif intent == "general_advice":
        reply = ("**Top 3 Security Tips:**\n"
                 "1. **Zero Trust:** Never trust, always verify every device and user.\n"
                 "2. **Patch Management:** Most attacks exploit known vulnerabilities that have already been patched.\n"
                 "3. **Strong Identity:** Use MFA and strong, unique passwords for every service.")

    elif intent == "help":
        reply = ("I am your security co-pilot. You can ask me things like:\n"
                 "- 'What is the current system status?'\n"
                 "- 'Explain what a DDoS attack is'\n"
                 "- 'How do I prevent SQL Injection?'\n"
                 "- 'What was the last detected attack?'\n"
                 "- 'Give me some security tips'")

    else:
        # Final fallback - generic but helpful security context
        replies = [
            "That's a good question. While I'm a specialized security AI, I'm best at explaining the threats detected by this system. Try asking about 'current status' or 'attack types'.",
            "I'm currently focused on monitoring your network traffic. If you have a question about a specific alert or how to secure your firewall, I'm here to help!",
            "I didn't quite catch that. Could you rephrase? You can ask me to 'explain DDoS' or for a 'status update'.",
            "Security is a broad field! I can help you with specific threats. Are you concerned about a particular IP address or attack type?"
        ]
        reply = random.choice(replies)

    log_event(f"Local AI query: {user_message[:60]}...", "INFO")

    # Update history
    updated_history = list(conversation_history or [])
    updated_history.append({"role": "user", "content": user_message})
    updated_history.append({"role": "assistant", "content": reply})

    return {"reply": reply, "history": updated_history, "status": "ok"}
