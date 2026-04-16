import React, { useState, useRef, useEffect } from "react";
import { sendChat, resetChat } from "../api";

export default function ChatBot() {
  const [messages, setMessages] = useState([
    {
      role: "assistant",
      content:
        "👋 Hello! I'm **Security AI**, your cybersecurity assistant.\n\n" +
        "I can help you:\n" +
        "• Explain detected attacks in simple language\n" +
        "• Suggest prevention methods\n" +
        "• Answer network security questions\n\n" +
        "Ask me anything about the threats detected in your network!",
    },
  ]);
  const [input, setInput]     = useState("");
  const [loading, setLoading] = useState(false);
  const bottomRef = useRef(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  const handleSend = async () => {
    const msg = input.trim();
    if (!msg || loading) return;

    setMessages(prev => [...prev, { role: "user", content: msg }]);
    setInput("");
    setLoading(true);

    try {
      const res = await sendChat(msg);
      setMessages(prev => [
        ...prev,
        { role: "assistant", content: res.reply || "No response received." },
      ]);
    } catch (err) {
      setMessages(prev => [
        ...prev,
        { role: "assistant", content: "⚠️ Failed to get response. Check that the backend is running and your OpenAI API key is configured." },
      ]);
    }
    setLoading(false);
  };

  const handleReset = async () => {
    try { await resetChat(); } catch (_) {}
    setMessages([
      { role: "assistant", content: "🔄 Conversation reset. How can I help you with network security?" },
    ]);
  };

  // Simple markdown-lite renderer (bold, line breaks, bullet points)
  const renderContent = (text) => {
    return text.split("\n").map((line, i) => {
      // Bold
      let processed = line.replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>");
      // Bullets
      if (processed.startsWith("• ") || processed.startsWith("- ")) {
        processed = `<span style="margin-left:8px">${processed}</span>`;
      }
      return (
        <span key={i}>
          <span dangerouslySetInnerHTML={{ __html: processed }} />
          {i < text.split("\n").length - 1 && <br />}
        </span>
      );
    });
  };

  return (
    <div className="card chat-container">
      <div className="card-header">
        <div className="card-title">
          🤖 Security AI Assistant
        </div>
        <button className="btn btn-sm btn-ghost" onClick={handleReset}>
          Reset Chat
        </button>
      </div>

      {/* Messages */}
      <div className="chat-messages">
        {messages.map((m, i) => (
          <div key={i} className={`chat-bubble ${m.role}`}>
            {m.role === "assistant" && <span className="role-tag">NetGuard AI</span>}
            <div>{renderContent(m.content)}</div>
          </div>
        ))}
        {loading && (
          <div className="chat-bubble assistant">
            <span className="role-tag">Security AI</span>
            <div style={{ display:"flex", gap:4, alignItems:"center" }}>
              <span style={{ animation:"blink 1s infinite", color:"var(--neon-cyan)" }}>●</span>
              <span style={{ animation:"blink 1s infinite 0.2s", color:"var(--neon-cyan)" }}>●</span>
              <span style={{ animation:"blink 1s infinite 0.4s", color:"var(--neon-cyan)" }}>●</span>
              <span style={{ marginLeft:8, color:"var(--text-muted)", fontSize:"0.78rem" }}>Analyzing...</span>
            </div>
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {/* Input */}
      <div className="chat-input-row">
        <input
          className="chat-input"
          type="text"
          placeholder="Ask about network attacks, security best practices..."
          value={input}
          onChange={e => setInput(e.target.value)}
          onKeyDown={e => e.key === "Enter" && handleSend()}
          disabled={loading}
        />
        <button className="btn btn-primary" onClick={handleSend} disabled={loading || !input.trim()}>
          {loading ? "…" : "Send"}
        </button>
      </div>
    </div>
  );
}
