from flask import Flask, request, jsonify, render_template_string
import socket
from urllib.parse import urlparse

app = Flask(__name__)

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "account", "update", "free",
    "secure", "bank", "ebay", "paypal", "password",
    "signin", "confirm", "reset"
]

HTML_PAGE = """
<!DOCTYPE html>
<html>
<head>
<title>URL Safety Checker</title>
<style>
body { background:black; color:#00ff00; font-family:Consolas; text-align:center; }
input, button { padding:10px; margin:10px; background:#001100; color:#00ff00; border:1px solid #00ff00; }
pre { border:1px solid #00ff00; padding:10px; height:250px; overflow:auto; }
</style>
</head>
<body>
<h2>URL SAFETY CHECKER</h2>
<input id="url" placeholder="Enter URL">
<button onclick="scan()">START SCAN</button>
<pre id="output">[+] Waiting for input</pre>

<script>
function scan() {
    const url = document.getElementById("url").value;
    const output = document.getElementById("output");

    fetch("/scan", {
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body:JSON.stringify({url})
    })
    .then(res=>res.json())
    .then(data=>output.textContent=data.logs.join("\\n"))
    .catch(()=>output.textContent="[-] Scan failed");
}
</script>
</body>
</html>
"""

@app.route("/")
def home():
    return render_template_string(HTML_PAGE)

@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json()
    url = data.get("url", "").strip()

    if not url:
        return jsonify({"logs": ["[-] TARGET URL REQUIRED"]})

    logs = []
    logs.append("[*] Analyzing URL...")

    try:
        domain = urlparse(url).netloc
        if "@" in domain:
            domain = domain.split("@")[-1]

        ip = socket.gethostbyname(domain)
        logs.append(f"[+] IP Address → {ip}")
    except:
        logs.append("[-] IP Resolution Failed")

    found = [k for k in SUSPICIOUS_KEYWORDS if k in url.lower()]

    logs.append("")
    if found:
        logs.append("[!] WARNING: Suspicious keywords detected")
    else:
        logs.append("[✓] URL appears safe")

    return jsonify({"logs": logs})