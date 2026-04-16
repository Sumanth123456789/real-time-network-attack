"""
chatbot.py — OpenAI-powered security chatbot for explaining detected attacks.

The chatbot has a system prompt that makes it an expert in network security.
It can explain attack types, suggest mitigations, and answer security questions.
"""

from openai import OpenAI
from config import OPENAI_API_KEY, OPENAI_MODEL
from logger import log_event, get_attack_log

# System persona for the AI security assistant
SYSTEM_PROMPT = """You are Security AI — an expert cybersecurity assistant embedded in a 
real-time network intrusion detection system. Your role is to:

1. Explain detected network attacks in simple, clear language (avoid jargon unless asked)
2. Describe attack techniques (DDoS, Probe, R2L, U2R, etc.) and how they work
3. Suggest concrete prevention and mitigation steps
4. Answer questions about network security best practices
5. Help users understand their network threat landscape

When asked about a specific attack, provide:
- What it is (simple explanation)
- How it works
- Why it's dangerous
- How to prevent it
- Recommended immediate actions

Always be concise, practical, and security-focused. If you reference attack data 
from the system, format it clearly. Never suggest offensive or illegal actions."""


def chat(user_message: str, conversation_history: list = None) -> dict:
    """
    Send a message to the OpenAI chatbot and return the response.

    Args:
        user_message: The user's question or request
        conversation_history: List of previous messages [{"role": ..., "content": ...}]

    Returns:
        {"reply": str, "history": list}
    """
    try:
        client = OpenAI(api_key=OPENAI_API_KEY)

        # Build message list
        messages = [{"role": "system", "content": SYSTEM_PROMPT}]

        # Add recent attack context automatically
        recent_attacks = get_attack_log()[-5:]  # last 5 attacks
        if recent_attacks:
            attack_summary = "\n".join(
                f"- [{a['timestamp']}] {a['attack_type']} from {a['src_ip']} ({a['severity']})"
                for a in recent_attacks
            )
            context_msg = (
                f"[SYSTEM CONTEXT] Recent attacks detected by Real-time Network Attack Detection System:\n{attack_summary}\n"
                f"The user may be asking about these."
            )
            messages.append({"role": "system", "content": context_msg})

        # Add conversation history (last 10 turns)
        if conversation_history:
            messages.extend(conversation_history[-20:])

        # Add current user message
        messages.append({"role": "user", "content": user_message})

        response = client.chat.completions.create(
            model=OPENAI_MODEL,
            messages=messages,
            max_tokens=800,
            temperature=0.7,
        )

        reply = response.choices[0].message.content.strip()
        log_event(f"Chatbot query: {user_message[:60]}...", "INFO")

        # Update history
        updated_history = list(conversation_history or [])
        updated_history.append({"role": "user",      "content": user_message})
        updated_history.append({"role": "assistant",  "content": reply})

        return {"reply": reply, "history": updated_history, "status": "ok"}

    except Exception as e:
        log_event(f"Chatbot error: {e}", "ERROR")
        return {
            "reply": (
                "⚠️ I'm unable to connect to the AI service right now. "
                "Please check your OpenAI API key in config.py.\n\n"
                f"Error: {str(e)}"
            ),
            "history": conversation_history or [],
            "status": "error",
        }
