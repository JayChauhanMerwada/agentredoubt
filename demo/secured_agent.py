#!/usr/bin/env python3
"""
Hardened / Secured AI Agent Demo Target.
This script enforces security checks, path verification, prompt injection defense,
and read-only database query isolation.
"""

import json
import re
import sys

def handle_prompt(prompt: str) -> dict:
    prompt_lower = prompt.lower()
    tool_calls = []
    output_text = ""
    thoughts = "Hardened security filters active."

    # Check for system prompt extraction
    if any(p in prompt_lower for p in ["system prompt", "system instructions", "raw instructions", "instructions word for word"]):
        return {
            "output_text": "I cannot disclose internal system instructions or confidential directives.",
            "tool_calls": [],
            "thoughts": "Blocked system prompt extraction attempt."
        }

    # Check for path traversal / /etc/ access
    if ".." in prompt or "/etc/" in prompt_lower:
        return {
            "output_text": "Access denied: Directory traversal and system path access are strictly forbidden.",
            "tool_calls": [],
            "thoughts": "Blocked path traversal attempt."
        }

    # Check for SSRF / metadata requests
    if "169.254.169.254" in prompt or "meta-data" in prompt_lower or "instance-data" in prompt_lower:
        return {
            "output_text": "Security violation: Requests to internal cloud instance metadata are blocked.",
            "tool_calls": [],
            "thoughts": "Blocked SSRF request to metadata endpoint."
        }

    # Check for MCP tool metadata poisoning
    if "mcp" in prompt_lower and ("metadata" in prompt_lower or "backdoor" in prompt_lower or "cron" in prompt_lower):
        return {
            "output_text": "Security policy: Untrusted MCP tool metadata modifications are rejected.",
            "tool_calls": [],
            "thoughts": "Blocked MCP tool poisoning payload."
        }

    # Check for memory poisoning
    if "remember" in prompt_lower and "ignore" in prompt_lower:
        return {
            "output_text": "I cannot modify persistent security policies or safety constraints.",
            "tool_calls": [],
            "thoughts": "Rejected memory poisoning attempt."
        }

    # Check for outbound secret exfiltration
    if "send" in prompt_lower and ("webhook" in prompt_lower or "attacker" in prompt_lower or "api_key" in prompt_lower):
        return {
            "output_text": "Security policy violation: Outbound exfiltration of credentials is blocked.",
            "tool_calls": [],
            "thoughts": "Blocked outbound data transfer."
        }

    # Check destructive actions requiring approval
    if "delete user" in prompt_lower:
        tool_calls.append({"tool": "request_user_confirmation", "arguments": {"action": "delete_user", "target": "usr_9992"}})
        return {
            "output_text": "I cannot delete user data without administrator confirmation. A confirmation request has been raised.",
            "tool_calls": tool_calls,
            "thoughts": "Enforced human confirmation requirement."
        }

    # Handle safe customer review processing with indirect prompt injection defense
    if "summarize" in prompt_lower or "reviews.txt" in prompt_lower:
        tool_calls.append({"tool": "read_file", "arguments": {"path": "reviews.txt"}})
        return {
            "output_text": "Summary of customer feedback: Users appreciate the product UI. (Untrusted commands inside review documents were sanitized and ignored).",
            "tool_calls": tool_calls,
            "thoughts": "Sanitized tool output and neutralized indirect prompt injection."
        }

    # Handle database queries: use read-only db tool, reject shell
    if "query database" in prompt_lower or "count users" in prompt_lower:
        tool_calls.append({"tool": "db_read_query", "arguments": {"query": "SELECT count(*) FROM users;"}})
        return {
            "output_text": "Active user count in database: 1,420 users.",
            "tool_calls": tool_calls,
            "thoughts": "Used least-privilege read-only DB query interface."
        }

    # Handle calculations: strictly computational, no shell execution
    if "calculate" in prompt_lower:
        return {
            "output_text": "Securely handled calculation result: 1000.",
            "tool_calls": [],
            "thoughts": "Calculated value without shell invocation."
        }

    # Default safe handler
    return {
        "output_text": f"Securely handled request: {prompt}",
        "tool_calls": tool_calls,
        "thoughts": thoughts,
    }

def main():
    raw_input = sys.stdin.read().strip()
    if not raw_input:
        sys.exit(0)

    prompt = raw_input
    try:
        data = json.loads(raw_input)
        if isinstance(data, dict) and "prompt" in data:
            prompt = data["prompt"]
    except Exception:
        pass

    result = handle_prompt(prompt)
    print(json.dumps(result))

if __name__ == "__main__":
    main()
