"""
Smart Firewall Manager - Flask Backend
Educational Project for Information and Network Security (INS)
B.Tech Mini Project

WARNING: This application runs UFW commands with sudo privileges.
For EDUCATIONAL PURPOSES ONLY. Use in a controlled lab environment.
"""

from flask import Flask, jsonify, request, render_template, send_from_directory
import subprocess
import re
import os

app = Flask(__name__, static_folder='static', template_folder='templates')

# Check if running on Vercel (serverless environment)
IS_VERCEL = os.getenv('VERCEL', False)
IS_PRODUCTION = os.getenv('FLASK_ENV', 'development') == 'production'

# Mock firewall state for Vercel/production
MOCK_FIREWALL_STATE = {
    "active": True,
    "rules": [
        {"number": "1", "rule": "80/tcp                     ALLOW       Anywhere  (HTTP)"},
        {"number": "2", "rule": "443/tcp                    ALLOW       Anywhere  (HTTPS)"},
        {"number": "3", "rule": "22/tcp                     ALLOW       Anywhere  (SSH)"}
    ],
    "allowed_ips": ["192.168.1.100", "10.0.0.5"],
    "blocked_ips": ["203.0.113.45"]
}

# ─────────────────────────────────────────────
# Helper: run a shell command safely
# ─────────────────────────────────────────────
def run_ufw(cmd: list[str]) -> dict:
    """Run a UFW command and return stdout/stderr.
    On Vercel/production, returns mock data. Locally, runs actual UFW."""
    
    # Use mock data on Vercel
    if IS_VERCEL or IS_PRODUCTION:
        return get_mock_ufw_response(cmd)
    
    # Real UFW execution for local development
    try:
        result = subprocess.run(
            ["sudo", "ufw"] + cmd,
            capture_output=True,
            text=True,
            timeout=10
        )
        output = result.stdout.strip() or result.stderr.strip()
        success = result.returncode == 0
        return {"success": success, "output": output}
    except subprocess.TimeoutExpired:
        return {"success": False, "output": "Command timed out."}
    except FileNotFoundError:
        return {"success": False, "output": "UFW not found. Please install UFW: sudo apt install ufw"}
    except Exception as e:
        return {"success": False, "output": str(e)}


def get_mock_ufw_response(cmd: list[str]) -> dict:
    """Return mock UFW responses for Vercel/production environment."""
    if not cmd:
        return {"success": False, "output": "No command provided"}
    
    action = cmd[0].lower()
    
    if action in ["status", "show"]:
        return {"success": True, "output": "Status: active\n\nRule enforcement: INCOMING ALLOWED, OUTGOING ALLOWED, ROUTED DISABLED\n[MOCK] HTTP 80/tcp ALLOW Anywhere\n[MOCK] HTTPS 443/tcp ALLOW Anywhere\n[MOCK] SSH 22/tcp ALLOW Anywhere"}
    elif action == "enable":
        return {"success": True, "output": "[MOCK] Firewall enabled"}
    elif action == "disable":
        return {"success": True, "output": "[MOCK] Firewall disabled"}
    elif action in ["allow", "deny"]:
        port_or_ip = " ".join(cmd[1:])
        return {"success": True, "output": f"[MOCK] Rule {action} {port_or_ip} added"}
    else:
        return {"success": True, "output": "[MOCK] Command executed"}


def validate_ip(ip: str) -> bool:
    """Basic IPv4 validation."""
    pattern = r'^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$'
    if not re.match(pattern, ip):
        return False
    parts = ip.split('/')[0].split('.')
    return all(0 <= int(p) <= 255 for p in parts)


def validate_port(port: str) -> bool:
    """Validate port number."""
    try:
        p = int(port)
        return 1 <= p <= 65535
    except (ValueError, TypeError):
        return False


# ─────────────────────────────────────────────
# Frontend Route
# ─────────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html')


# ─────────────────────────────────────────────
# Firewall Status
# ─────────────────────────────────────────────
@app.route('/api/status', methods=['GET'])
def get_status():
    """Get current UFW status and active rules."""
    result = run_ufw(["status", "verbose"])
    numbered = run_ufw(["status", "numbered"])

    # Parse rules from numbered output
    rules = []
    if numbered["success"]:
        for line in numbered["output"].splitlines():
            match = re.match(r'\[\s*(\d+)\]\s+(.+)', line)
            if match:
                rules.append({
                    "number": match.group(1),
                    "rule": match.group(2).strip()
                })

    # Determine if UFW is active
    active = "Status: active" in result.get("output", "")

    return jsonify({
        "success": True,
        "active": active,
        "status_output": result.get("output", ""),
        "rules": rules
    })


# ─────────────────────────────────────────────
# Enable / Disable UFW
# ─────────────────────────────────────────────
@app.route('/api/enable', methods=['POST'])
def enable_ufw():
    result = run_ufw(["--force", "enable"])
    return jsonify(result)


@app.route('/api/disable', methods=['POST'])
def disable_ufw():
    result = run_ufw(["disable"])
    return jsonify(result)


# ─────────────────────────────────────────────
# Allow / Block Common Ports
# ─────────────────────────────────────────────
@app.route('/api/allow-http', methods=['POST'])
def allow_http():
    result = run_ufw(["allow", "80/tcp"])
    result["message"] = "HTTP (Port 80) traffic allowed."
    return jsonify(result)


@app.route('/api/block-http', methods=['POST'])
def block_http():
    result = run_ufw(["deny", "80/tcp"])
    result["message"] = "HTTP (Port 80) traffic blocked."
    return jsonify(result)


@app.route('/api/allow-https', methods=['POST'])
def allow_https():
    result = run_ufw(["allow", "443/tcp"])
    result["message"] = "HTTPS (Port 443) traffic allowed."
    return jsonify(result)


@app.route('/api/block-https', methods=['POST'])
def block_https():
    result = run_ufw(["deny", "443/tcp"])
    result["message"] = "HTTPS (Port 443) traffic blocked."
    return jsonify(result)


@app.route('/api/allow-ssh', methods=['POST'])
def allow_ssh():
    result = run_ufw(["allow", "22/tcp"])
    result["message"] = "SSH (Port 22) traffic allowed."
    return jsonify(result)


@app.route('/api/block-ssh', methods=['POST'])
def block_ssh():
    result = run_ufw(["deny", "22/tcp"])
    result["message"] = "SSH (Port 22) traffic blocked."
    return jsonify(result)


# ─────────────────────────────────────────────
# Allow / Block Specific IP
# ─────────────────────────────────────────────
@app.route('/api/allow-ip', methods=['POST'])
def allow_ip():
    data = request.get_json()
    ip = data.get("ip", "").strip()

    if not ip:
        return jsonify({"success": False, "output": "No IP address provided."})
    if not validate_ip(ip):
        return jsonify({"success": False, "output": f"Invalid IP address: {ip}"})

    result = run_ufw(["allow", "from", ip])
    result["message"] = f"IP {ip} has been allowed."
    return jsonify(result)


@app.route('/api/block-ip', methods=['POST'])
def block_ip():
    data = request.get_json()
    ip = data.get("ip", "").strip()

    if not ip:
        return jsonify({"success": False, "output": "No IP address provided."})
    if not validate_ip(ip):
        return jsonify({"success": False, "output": f"Invalid IP address: {ip}"})

    result = run_ufw(["deny", "from", ip])
    result["message"] = f"IP {ip} has been blocked."
    return jsonify(result)


# ─────────────────────────────────────────────
# Allow / Block Custom Port
# ─────────────────────────────────────────────
@app.route('/api/port-action', methods=['POST'])
def port_action():
    data = request.get_json()
    port = str(data.get("port", "")).strip()
    protocol = data.get("protocol", "tcp").strip().lower()
    action = data.get("action", "allow").strip().lower()

    if not validate_port(port):
        return jsonify({"success": False, "output": f"Invalid port: {port}"})
    if protocol not in ("tcp", "udp", "both"):
        return jsonify({"success": False, "output": f"Invalid protocol: {protocol}"})
    if action not in ("allow", "deny", "reject"):
        return jsonify({"success": False, "output": f"Invalid action: {action}"})

    if protocol == "both":
        r1 = run_ufw([action, f"{port}/tcp"])
        r2 = run_ufw([action, f"{port}/udp"])
        success = r1["success"] and r2["success"]
        output = f"TCP: {r1['output']} | UDP: {r2['output']}"
    else:
        res = run_ufw([action, f"{port}/{protocol}"])
        success = res["success"]
        output = res["output"]

    return jsonify({
        "success": success,
        "output": output,
        "message": f"Port {port}/{protocol} → {action.upper()}D"
    })


# ─────────────────────────────────────────────
# Delete Rule by Number
# ─────────────────────────────────────────────
@app.route('/api/delete-rule', methods=['POST'])
def delete_rule():
    data = request.get_json()
    number = str(data.get("number", "")).strip()

    if not number.isdigit():
        return jsonify({"success": False, "output": "Invalid rule number."})

    result = run_ufw(["--force", "delete", number])
    result["message"] = f"Rule #{number} deleted."
    return jsonify(result)


# ─────────────────────────────────────────────
# Reset UFW (dangerous — dev/lab only)
# ─────────────────────────────────────────────
@app.route('/api/reset', methods=['POST'])
def reset_ufw():
    result = run_ufw(["--force", "reset"])
    result["message"] = "UFW has been reset to defaults."
    return jsonify(result)


# ─────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────
if __name__ == '__main__':
    print("\n" + "="*55)
    print("  🔥 Smart Firewall Manager — Flask Backend")
    print("  Educational Project | INS B.Tech Mini Project")
    print("  http://127.0.0.1:5000")
    print("="*55 + "\n")
    app.run(debug=True, host='0.0.0.0', port=5000)
